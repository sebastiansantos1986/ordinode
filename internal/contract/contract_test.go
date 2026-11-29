package contract

import (
	"context"
	"crypto"
	"crypto/x509"
	"net/http"
	"testing"

	"github.com/sebastiansantos1986/ordinode/internal/api"
	"github.com/sebastiansantos1986/ordinode/internal/apple/apns"
	"github.com/sebastiansantos1986/ordinode/internal/apple/commands"
	"github.com/sebastiansantos1986/ordinode/internal/apple/enrollprofile"
	"github.com/sebastiansantos1986/ordinode/internal/apple/mdmserver"
	"github.com/sebastiansantos1986/ordinode/internal/cms"
	"github.com/sebastiansantos1986/ordinode/internal/core"
	"github.com/sebastiansantos1986/ordinode/internal/identity"
	"github.com/sebastiansantos1986/ordinode/internal/pki"
	"github.com/sebastiansantos1986/ordinode/internal/plist"
	"github.com/sebastiansantos1986/ordinode/internal/scep"
	"github.com/sebastiansantos1986/ordinode/internal/store/memory"
	"github.com/sebastiansantos1986/ordinode/internal/store/postgres"
	"github.com/sebastiansantos1986/ordinode/internal/windows/enroll"
	"github.com/sebastiansantos1986/ordinode/internal/windows/omadm"
)

// Interfaces.
var (
	_ core.Store              = (*memory.Store)(nil)
	_ core.Store              = (*postgres.Store)(nil)
	_ pki.CertStore           = core.Store(nil)
	_ pki.CA                  = (*pki.LocalCA)(nil)
	_ core.PlatformCommands   = commands.Platform{}
	_ core.PlatformCommands   = omadm.Platform{}
	_ apns.Pusher             = (*apns.Client)(nil)
	_ scep.ChallengeValidator = scep.ValidatorFunc(nil)
	_ http.Handler            = (*scep.Server)(nil)
	_ http.Handler            = (*omadm.Server)(nil)
	_ http.Handler            = (*api.API)(nil)
)

// Function signatures.
var (
	_ func(any) ([]byte, error)                                                           = plist.Marshal
	_ func([]byte, any) error                                                             = plist.Unmarshal
	_ func([]byte, *x509.Certificate, crypto.Signer, *cms.SignOptions) ([]byte, error)    = cms.Sign
	_ func([]byte, *x509.Certificate, crypto.Signer, []*x509.Certificate) ([]byte, error) = cms.SignDetached
	_ func([]byte) (*cms.SignedData, error)                                               = cms.Parse
	_ func([]byte) (*cms.SignedData, error)                                               = cms.Verify
	_ func([]byte, []byte) (*cms.SignedData, error)                                       = cms.VerifyDetached
	_ func([]*x509.Certificate) ([]byte, error)                                           = cms.DegenerateCertificates
	_ func([]byte, []*x509.Certificate, cms.EncryptionAlgorithm) ([]byte, error)          = cms.Encrypt
	_ func([]byte, *x509.Certificate, crypto.Decrypter) ([]byte, error)                   = cms.Decrypt

	_ func(pki.Config, pki.CertStore) (*pki.LocalCA, error) = pki.LoadOrCreate
	_ func(scep.Config) (*scep.Server, error)               = scep.New

	_ func(apns.ClientConfig) (*apns.Client, error)                                       = apns.NewClient
	_ func(*x509.Certificate) (string, error)                                             = apns.TopicFromCertificate
	_ func(apns.Pusher) core.Notifier                                                     = apns.NewNotifier
	_ func(enrollprofile.Options) ([]byte, error)                                         = enrollprofile.Generate
	_ func([]byte, *x509.Certificate, crypto.Signer, []*x509.Certificate) ([]byte, error) = enrollprofile.Sign

	_ func(mdmserver.Config) (*mdmserver.Server, error) = mdmserver.New

	_ func(string, []string) ([]byte, error)               = commands.DeviceInformation
	_ func(string) ([]byte, error)                         = commands.SecurityInfo
	_ func(string, bool) ([]byte, error)                   = commands.InstalledApplicationList
	_ func(string) ([]byte, error)                         = commands.ProfileList
	_ func(string, []byte) ([]byte, error)                 = commands.InstallProfile
	_ func(string, string) ([]byte, error)                 = commands.RemoveProfile
	_ func(string, string, string, string) ([]byte, error) = commands.DeviceLock
	_ func(string, string) ([]byte, error)                 = commands.EraseDevice
	_ func(string) ([]byte, error)                         = commands.RestartDevice
	_ func([]byte) (*commands.Response, error)             = commands.ParseResponse
	_ func([]byte) (*core.InventorySnapshot, error)        = commands.ParseDeviceInformation
	_ func([]byte) (*core.InventorySnapshot, error)        = commands.ParseSecurityInfo
	_ func([]byte) (*core.InventorySnapshot, error)        = commands.ParseInstalledApplicationList
	_ func([]byte) (*core.InventorySnapshot, error)        = commands.ParseProfileList
	_ func([]byte) (string, error)                         = commands.ProfileIdentifier
	_ func() commands.Platform                             = commands.NewPlatform

	_ func(enroll.Config) (*enroll.Server, error)      = enroll.New
	_ func(enroll.ProvisioningOptions) ([]byte, error) = enroll.BuildProvisioningDoc
	_ func(omadm.Config) (*omadm.Server, error)        = omadm.New
	_ func() omadm.Platform                            = omadm.NewPlatform

	_ func() *memory.Store                                   = memory.New
	_ func(context.Context, string) (*postgres.Store, error) = postgres.Open
	_ func(core.Deps) (*core.Services, error)                = core.NewServices
	_ func(api.Config) (*api.API, error)                     = api.New
	_ func(*http.Request) (*x509.Certificate, error)         = identity.Extractor{}.ClientCert
)

// Register methods.
var (
	_ func(*http.ServeMux) = (*scep.Server)(nil).Register
	_ func(*http.ServeMux) = (*mdmserver.Server)(nil).Register
	_ func(*http.ServeMux) = (*enroll.Server)(nil).Register
	_ func(*http.ServeMux) = (*omadm.Server)(nil).Register
	_ func(*http.ServeMux) = (*api.API)(nil).Register
)

func TestContractsCompile(t *testing.T) {}
