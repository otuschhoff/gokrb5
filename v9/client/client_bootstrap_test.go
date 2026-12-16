package client

import (
	"os"
	"path/filepath"
	"testing"
	"time"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	"github.com/otuschhoff/gokrb5/v9/config"
	"github.com/otuschhoff/gokrb5/v9/credentials"
	"github.com/otuschhoff/gokrb5/v9/iana/etypeid"
	"github.com/otuschhoff/gokrb5/v9/iana/nametype"
	"github.com/otuschhoff/gokrb5/v9/keytab"
	"github.com/otuschhoff/gokrb5/v9/messages"
	"github.com/otuschhoff/gokrb5/v9/types"
)

func TestNewWithKeytabFile(t *testing.T) {
	t.Parallel()

	cfg, err := config.NewDNSAutoDiscovery("EXAMPLE.TEST")
	require.NoError(t, err)

	kt := keytab.New()
	require.NoError(t, kt.AddEntry("alice", "EXAMPLE.TEST", []byte("password"), time.Now().UTC(), 1, etypeid.AES256_CTS_HMAC_SHA1_96))
	raw, err := kt.Marshal()
	require.NoError(t, err)

	ktPath := filepath.Join(t.TempDir(), "alice.keytab")
	require.NoError(t, os.WriteFile(ktPath, raw, 0o600))

	cl, err := NewWithKeytabFile("alice", "EXAMPLE.TEST", ktPath, cfg)
	require.NoError(t, err)
	defer cl.Destroy()
	assert.Equal(t, "alice", cl.Credentials().UserName())
	assert.Equal(t, "EXAMPLE.TEST", cl.Credentials().Realm())

	_, err = NewWithKeytabFile("alice", "EXAMPLE.TEST", ktPath, nil)
	assert.Error(t, err)
}

func TestNewFromDefaultCCache(t *testing.T) {
	cfg, err := config.NewDNSAutoDiscovery("EXAMPLE.TEST")
	require.NoError(t, err)

	tkt := messages.Ticket{
		TktVNO: 5,
		Realm:  "EXAMPLE.TEST",
		SName:  types.NewPrincipalName(nametype.KRB_NT_SRV_INST, "krbtgt/EXAMPLE.TEST"),
		EncPart: types.EncryptedData{
			EType:  etypeid.AES256_CTS_HMAC_SHA1_96,
			KVNO:   1,
			Cipher: []byte("dummy-cipher"),
		},
	}
	tktBytes, err := tkt.Marshal()
	require.NoError(t, err)

	ccPath := filepath.Join(t.TempDir(), "krb5cc_test")
	cc := credentials.NewCCache(
		types.NewPrincipalName(nametype.KRB_NT_PRINCIPAL, "alice"),
		"EXAMPLE.TEST",
	)
	cc.Credentials = append(cc.Credentials, &credentials.Credential{
		Client: credentials.Principal{
			Realm:         "EXAMPLE.TEST",
			PrincipalName: types.NewPrincipalName(nametype.KRB_NT_PRINCIPAL, "alice"),
		},
		Server: credentials.Principal{
			Realm:         "EXAMPLE.TEST",
			PrincipalName: types.NewPrincipalName(nametype.KRB_NT_SRV_INST, "krbtgt/EXAMPLE.TEST"),
		},
		Key: types.EncryptionKey{
			KeyType:  etypeid.AES256_CTS_HMAC_SHA1_96,
			KeyValue: make([]byte, 32),
		},
		AuthTime:  time.Now().UTC(),
		StartTime: time.Now().UTC(),
		EndTime:   time.Now().UTC().Add(time.Hour),
		RenewTill: time.Now().UTC().Add(2 * time.Hour),
		Ticket:    tktBytes,
	})
	raw, err := cc.Marshal()
	require.NoError(t, err)
	require.NoError(t, os.WriteFile(ccPath, raw, 0o600))

	t.Setenv("KRB5CCNAME", "FILE:"+ccPath)

	cl, err := NewFromDefaultCCache(cfg)
	require.NoError(t, err)
	defer cl.Destroy()
	assert.Equal(t, "alice", cl.Credentials().UserName())
	assert.Equal(t, "EXAMPLE.TEST", cl.Credentials().Realm())

	_, err = NewFromDefaultCCache(nil)
	assert.Error(t, err)
}
