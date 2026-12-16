package service

import (
	"bytes"
	"encoding/base64"
	"errors"
	"fmt"
	"strings"
	"time"

	"github.com/otuschhoff/gokrb5/v9/client"
	"github.com/otuschhoff/gokrb5/v9/config"
	"github.com/otuschhoff/gokrb5/v9/credentials"
)

// KRB5BasicAuthenticator implements [credentials.Authenticator].
// It takes username and password so can be used for basic authentication.
type KRB5BasicAuthenticator struct {
	BasicHeaderValue string
	serviceSettings  *Settings
	clientSettings   *client.Settings
	clientConfig     *config.Config
}

// NewKRB5BasicAuthenticator creates a Kerberos Basic authenticator.
func NewKRB5BasicAuthenticator(
	headerVal string,
	krb5conf *config.Config,
	serviceSettings *Settings,
	clientSettings *client.Settings,
) KRB5BasicAuthenticator {
	var authenticator KRB5BasicAuthenticator
	authenticator.BasicHeaderValue = headerVal
	authenticator.clientConfig = krb5conf
	authenticator.serviceSettings = serviceSettings
	authenticator.clientSettings = clientSettings
	return authenticator
}

// Authenticate and return the identity. The boolean indicates if the authentication was successful.
//
//nolint:ireturn // Implements the credentials.Authenticator contract.
func (a KRB5BasicAuthenticator) Authenticate() (credentials.Identity, bool, error) {
	realm, username, password, err := parseBasicHeaderValue(a.BasicHeaderValue)
	if err != nil {
		return nil, false, fmt.Errorf("could not parse basic authentication header: %w", err)
	}
	defer clear(password)
	cl, err := client.NewWithPassword(username, realm, password, a.clientConfig)
	if err != nil {
		return nil, false, fmt.Errorf("could not create client: %w", err)
	}
	defer cl.Destroy()
	if err = cl.Login(); err != nil {
		// Username and/or password could be wrong
		return nil, false, fmt.Errorf("error with user credentials during login: %w", err)
	}
	tkt, _, err := cl.GetServiceTicket(a.serviceSettings.SName())
	if err != nil {
		return nil, false, fmt.Errorf("could not get service ticket: %w", err)
	}
	if err = tkt.DecryptEncPart(a.serviceSettings.Keytab, a.serviceSettings.KeytabPrincipal()); err != nil {
		return nil, false, fmt.Errorf("could not decrypt service ticket: %w", err)
	}
	c := credentials.NewFromPrincipalName(tkt.DecryptedEncPart.CName, tkt.DecryptedEncPart.CRealm)
	c.SetAuthTime(time.Now().UTC())
	c.SetValidUntil(tkt.DecryptedEncPart.EndTime)
	if err = attachPACCredentials(c, &tkt, a.serviceSettings); err != nil {
		return nil, false, err
	}
	c.SetAuthenticated(true)
	return c, true, nil
}

// Mechanism returns the authentication mechanism.
func (a KRB5BasicAuthenticator) Mechanism() string {
	return "Kerberos Basic"
}

func parseBasicHeaderValue(s string) (string, string, []byte, error) {
	b, err := base64.StdEncoding.DecodeString(s)
	if err != nil {
		return "", "", nil, fmt.Errorf("decode basic authentication value: %w", err)
	}
	defer clear(b)
	userBytes, passwordBytes, found := bytes.Cut(b, []byte(":"))
	if !found {
		return "", "", nil, errors.New("basic authentication value does not contain a password separator")
	}
	user := string(userBytes)
	password := append([]byte(nil), passwordBytes...)
	if domain, username, ok := strings.Cut(user, `\`); ok {
		return domain, username, password, nil
	}
	if username, domain, ok := strings.Cut(user, "@"); ok {
		return domain, username, password, nil
	}
	return "", user, password, nil
}
