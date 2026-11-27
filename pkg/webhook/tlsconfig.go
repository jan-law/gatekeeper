package webhook

import (
	"context"
	"crypto/tls"
	"errors"
	"fmt"
	"slices"
	"strings"
	"time"

	configv1 "github.com/openshift/api/config/v1"
	openshifttls "github.com/openshift/controller-runtime-common/pkg/tls"
	libgocrypto "github.com/openshift/library-go/pkg/crypto"
	apierrors "k8s.io/apimachinery/pkg/api/errors"
	"k8s.io/apimachinery/pkg/api/meta"
	"k8s.io/apimachinery/pkg/runtime"
	"k8s.io/client-go/rest"
	ctrl "sigs.k8s.io/controller-runtime"
	"sigs.k8s.io/controller-runtime/pkg/client"
)

var (
	// errInvalidTLSGroups marks an invalid --tls-groups value so the caller exits instead of using defaults.
	errInvalidTLSGroups = errors.New("invalid --tls-groups value")
	// errInvalidTLSCipherSuites marks an invalid --tls-cipher-suites value so the caller exits instead of using defaults.
	errInvalidTLSCipherSuites = errors.New("invalid --tls-cipher-suites value")
)

const apiServerTLSProfileTimeout = 10 * time.Second

// TLSProfileOverrides marks TLS profile fields supplied by flags, so the watcher ignores changes to them.
type TLSProfileOverrides struct {
	MinVersion   configv1.TLSProtocolVersion
	CipherSuites bool
	Groups       bool
}

// ResolveTLSConfig merges the TLS settings used by the webhook server. Flag values take precedence, then the
// APIServer TLS profile. The minimum TLS version comes from --tls-min-version when set, otherwise from the
// APIServer TLS profile, falling back to 1.3 when the profile is unavailable.
func ResolveTLSConfig(
	ctx context.Context, cfg *rest.Config, scheme *runtime.Scheme, minVersion, cipherSuites, groups, clientCAName string,
) (tlsOpts []func(*tls.Config), watchAPIServer bool, initialProfile configv1.TLSProfileSpec, err error) {
	flagCiphers := splitCommaList(cipherSuites)
	flagGroups := splitCommaList(groups)
	flagTLSGroups := make([]configv1.TLSGroup, 0, len(flagGroups))

	for _, group := range flagGroups {
		flagTLSGroups = append(flagTLSGroups, configv1.TLSGroup(group))
	}

	allFlagsSet := minVersion != "" && len(flagCiphers) > 0 && len(flagTLSGroups) > 0

	// Parse and validate the flags first so an invalid value fails before any cluster lookup.
	flagProfile := configv1.TLSProfileSpec{MinTLSVersion: configv1.VersionTLS13, Ciphers: flagCiphers}

	if minVersion != "" {
		minVersionID, err := ParseTLSVersion(minVersion)
		if err != nil {
			return nil, false, configv1.TLSProfileSpec{}, err
		}

		flagProfile.MinTLSVersion = configv1.TLSProtocolVersion(libgocrypto.TLSVersionToNameOrDie(minVersionID))
	}

	if _, unsupportedCiphers := openshifttls.NewTLSConfigFromProfile(flagProfile); len(unsupportedCiphers) > 0 {
		return nil, false, configv1.TLSProfileSpec{}, fmt.Errorf("%w: %v", errInvalidTLSCipherSuites, unsupportedCiphers)
	}

	if _, unsupportedGroups := libgocrypto.TLSGroupsToCurveIDs(flagTLSGroups); len(unsupportedGroups) > 0 {
		return nil, false, configv1.TLSProfileSpec{}, fmt.Errorf("%w: %v", errInvalidTLSGroups, unsupportedGroups)
	}

	// Start with gatekeeper default, then apply apiserver and flags
	spec := configv1.TLSProfileSpec{MinTLSVersion: configv1.VersionTLS13}

	if !allFlagsSet && cfg != nil {
		initialProfile, watchAPIServer = readAPIServerTLSProfile(ctx, cfg, scheme)

		if initialProfile.MinTLSVersion != "" {
			spec.MinTLSVersion = initialProfile.MinTLSVersion
		}

		spec.Ciphers = initialProfile.Ciphers
		spec.Groups = initialProfile.Groups
	}

	// Apply the flags last so they take precedence over the defaults and the APIServer profile.
	if minVersion != "" {
		spec.MinTLSVersion = flagProfile.MinTLSVersion
	}

	if len(flagCiphers) > 0 {
		spec.Ciphers = flagCiphers
	}

	if len(flagTLSGroups) > 0 {
		spec.Groups = flagTLSGroups
	}

	tlsOpt, unsupported := openshifttls.NewTLSConfigFromProfile(spec)

	if len(unsupported) > 0 {
		log.Info("Some APIServer TLS values are not supported and will be ignored", "values", unsupported)
	}

	if len(spec.Ciphers) > 0 && spec.MinTLSVersion == configv1.VersionTLS13 {
		log.Info("TLS cipher suites are ignored for TLS 1.3", "cipherSuites", spec.Ciphers)
	}

	opts := []func(*tls.Config){tlsOpt}

	if clientCAName != "" {
		opts = append(opts, func(cfg *tls.Config) {
			cfg.VerifyConnection = GetCertNameVerifier()
		})
	}

	return opts, watchAPIServer, initialProfile, nil
}

// SetupAPIServerTLSWatcher restarts the process when APIServer profile fields used by Gatekeeper change.
func SetupAPIServerTLSWatcher(
	mgr ctrl.Manager,
	initialProfile configv1.TLSProfileSpec,
	overrides TLSProfileOverrides,
	onChange func(oldProfile, currentProfile configv1.TLSProfileSpec),
) error {
	watcher := &openshifttls.SecurityProfileWatcher{
		Client:                mgr.GetClient(),
		InitialTLSProfileSpec: initialProfile,
		OnProfileChange: func(_ context.Context, oldProfile, currentProfile configv1.TLSProfileSpec) {
			if profileChanged(oldProfile, currentProfile, overrides) {
				onChange(oldProfile, currentProfile)
			}
		},
	}

	return watcher.SetupWithManager(mgr)
}

// profileChanged reports whether APIServer fields used by Gatekeeper changed enough to require a restart.
func profileChanged(oldProfile, currentProfile configv1.TLSProfileSpec, overrides TLSProfileOverrides) bool {
	effectiveMinVersion := currentProfile.MinTLSVersion
	if overrides.MinVersion != "" {
		effectiveMinVersion = overrides.MinVersion
	}
	if effectiveMinVersion == "" {
		effectiveMinVersion = configv1.VersionTLS13
	}

	return (overrides.MinVersion == "" && oldProfile.MinTLSVersion != currentProfile.MinTLSVersion) ||
		(!overrides.CipherSuites && effectiveMinVersion != configv1.VersionTLS13 && !slices.Equal(oldProfile.Ciphers, currentProfile.Ciphers)) ||
		(!overrides.Groups && !slices.Equal(oldProfile.Groups, currentProfile.Groups))
}

func splitCommaList(values string) []string {
	return strings.Fields(strings.ReplaceAll(values, ",", " "))
}

func readAPIServerTLSProfile(
	ctx context.Context, cfg *rest.Config, scheme *runtime.Scheme,
) (profile configv1.TLSProfileSpec, watchable bool) {
	// Static mapping for APIServer keeps the lookup inside fetchCtx.
	mapper := meta.NewDefaultRESTMapper(nil)
	mapper.Add(configv1.GroupVersion.WithKind("APIServer"), meta.RESTScopeRoot)

	apiServerClient, err := client.New(cfg, client.Options{Scheme: scheme, Mapper: mapper})
	if err != nil {
		log.Error(err, "Failed to create a client for the APIServer resource")

		return configv1.TLSProfileSpec{}, false
	}

	fetchCtx, cancel := context.WithTimeout(ctx, apiServerTLSProfileTimeout)
	defer cancel()

	return fetchAPIServerTLSProfile(fetchCtx, apiServerClient)
}

func fetchAPIServerTLSProfile(ctx context.Context, apiServerClient client.Client) (profile configv1.TLSProfileSpec, watchable bool) {
	profile, err := openshifttls.FetchAPIServerTLSProfile(ctx, apiServerClient)
	switch {
	case err == nil:
		return profile, true
	case meta.IsNoMatchError(err) || apierrors.IsNotFound(err):
		log.Info("The APIServer TLS profile is not served by this cluster; using Go TLS defaults")

		return configv1.TLSProfileSpec{}, false
	case apierrors.IsForbidden(err):
		log.Info("Access to the APIServer TLS profile is forbidden; using Go TLS defaults")

		return configv1.TLSProfileSpec{}, false
	default:
		log.Error(err, "Failed to read the APIServer TLS profile; using Go TLS defaults and skipping the watch")

		return configv1.TLSProfileSpec{}, false
	}
}
