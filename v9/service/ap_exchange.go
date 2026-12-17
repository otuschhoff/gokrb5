package service

import (
	"crypto/md5" // #nosec G501 -- RFC 4121 section 4.1.1.2 fixes the channel-binding digest length.
	"crypto/subtle"
	"errors"
	"fmt"
	"slices"
	"time"

	"github.com/otuschhoff/gokrb5/v9/credentials"
	"github.com/otuschhoff/gokrb5/v9/gssapi"
	"github.com/otuschhoff/gokrb5/v9/iana/adtype"
	"github.com/otuschhoff/gokrb5/v9/iana/chksumtype"
	"github.com/otuschhoff/gokrb5/v9/iana/errorcode"
	"github.com/otuschhoff/gokrb5/v9/iana/flags"
	"github.com/otuschhoff/gokrb5/v9/iana/msflags"
	"github.com/otuschhoff/gokrb5/v9/keytab"
	"github.com/otuschhoff/gokrb5/v9/messages"
	"github.com/otuschhoff/gokrb5/v9/types"
)

// APREQResult contains the established identity and GSS negotiation data.
type APREQResult struct {
	Credentials *credentials.Credentials
	Checksum    gssapi.AuthenticatorChecksum
	HasChecksum bool
}

// VerifyAPREQ verifies a service AP_REQ and returns the authenticated client's credentials on success.
func VerifyAPREQ(apReq *messages.APReq, s *Settings) (bool, *credentials.Credentials, error) {
	result, err := VerifyAPREQWithResult(apReq, s)
	if err != nil {
		return false, nil, err
	}
	return true, result.Credentials, nil
}

// VerifyAPREQWithResult verifies an AP_REQ and returns its GSS negotiation data.
// The result contains authenticated credentials only on success.
func VerifyAPREQWithResult(apReq *messages.APReq, s *Settings) (APREQResult, error) {
	var result APREQResult
	if err := verifyServiceAPREQ(apReq, s); err != nil {
		return result, err
	}
	cbtAdvertised, err := authenticatorAdvertisesCBT(apReq.Authenticator.AuthorizationData)
	if err != nil {
		return result, err
	}
	checksum, hasChecksum, err := verifyAuthenticatorChecksumWithCBT(apReq.Authenticator.Cksum, s, cbtAdvertised)
	if err != nil {
		return result, err
	}
	result.Checksum = checksum
	result.HasChecksum = hasChecksum

	// Check for replay
	if s.ReplayCache().IsReplay(apReq.Ticket.SName, apReq.Authenticator) {
		return result, serviceTicketError(&apReq.Ticket, errorcode.KRB_AP_ERR_REPEAT, "replay detected")
	}

	c := credentials.NewFromPrincipalName(apReq.Authenticator.CName, apReq.Authenticator.CRealm)
	c.SetAuthTime(time.Now().UTC())
	c.SetValidUntil(apReq.Ticket.DecryptedEncPart.EndTime)
	if checksum.Flags&gssapi.ContextFlagDeleg != 0 {
		delegated, err := extractDelegatedCredentials(checksum, apReq.Ticket.DecryptedEncPart.Key)
		if err != nil {
			return result, err
		}
		c.SetDelegatedCredentials(delegated)
	}

	if s.DecodePAC() {
		if err := attachPACCredentials(c, &apReq.Ticket, s); err != nil {
			return result, err
		}
	}
	c.SetAuthenticated(true)
	result.Credentials = c
	return result, nil
}

func verifyServiceAPREQ(apReq *messages.APReq, s *Settings) error {
	if apReq == nil {
		return errors.New("service AP-REQ is nil")
	}
	if s == nil {
		return errors.New("service settings are nil")
	}
	ticket := &apReq.Ticket
	if !servicePrincipalAllowed(ticket.SName, ticket.Realm, s) {
		return serviceTicketError(ticket, errorcode.KRB_AP_ERR_NOT_US, "ticket service principal is not accepted")
	}
	ok, err := verifyTicketAndAuthenticator(apReq, s)
	if err != nil {
		return serviceVerificationError(err)
	}
	if !ok {
		return errors.New("service AP-REQ verification did not succeed")
	}
	if s.RequireHostAddr() && len(ticket.DecryptedEncPart.CAddr) == 0 {
		return serviceTicketError(ticket, errorcode.KRB_AP_ERR_BADADDR, "ticket does not contain HostAddress values required")
	}
	return nil
}

func verifyTicketAndAuthenticator(apReq *messages.APReq, s *Settings) (bool, error) {
	if types.IsFlagSet(&apReq.APOptions, flags.APOptionUseSessionKey) && s.TicketKeyProvider() != nil {
		key, err := s.TicketKeyProvider().TicketKey(apReq)
		if err != nil {
			return false, fmt.Errorf("resolve user-to-user ticket key: %w", err)
		}
		ok, err := apReq.VerifyWithKey(key, s.MaxClockSkew(), s.ClientAddress())
		if err != nil {
			return false, fmt.Errorf("verify user-to-user AP-REQ: %w", err)
		}
		return ok, nil
	}
	ok, err := apReq.Verify(s.Keytab, s.MaxClockSkew(), s.ClientAddress(), s.KeytabPrincipal())
	if err != nil {
		return false, fmt.Errorf("verify AP-REQ: %w", err)
	}
	return ok, nil
}

func serviceTicketError(ticket *messages.Ticket, code int32, detail string) messages.KRBError {
	return messages.NewKRBError(ticket.SName, ticket.Realm, code, detail)
}

func serviceVerificationError(err error) error {
	// Preserve wire errors and their existing wrapping, including bare KRB-ERRORs.
	if _, ok := errors.AsType[messages.KRBError](err); ok {
		return err
	}
	return fmt.Errorf("verify service AP-REQ: %w", err)
}

func servicePrincipalAllowed(sname types.PrincipalName, realm string, settings *Settings) bool {
	if settings == nil || settings.Keytab == nil {
		return false
	}
	keytabPrincipals := settings.Keytab.Principals()
	inKeytab := func() bool {
		return slices.ContainsFunc(keytabPrincipals, func(principal keytab.Principal) bool {
			return principalMatchesTicket(principal, sname, realm)
		})
	}
	if len(settings.servicePrincipals) == 0 {
		return inKeytab()
	}
	for _, configured := range settings.servicePrincipals {
		principalName, configuredRealm := types.ParseSPNString(configured)
		if !principalName.Equal(sname) {
			continue
		}
		if configuredRealm != "" {
			if types.RealmEqual(configuredRealm, realm) {
				return true
			}
			continue
		}
		if inKeytab() {
			return true
		}
	}
	return false
}

func principalMatchesTicket(principal keytab.Principal, sname types.PrincipalName, realm string) bool {
	return types.PrincipalName{NameType: principal.NameType, NameString: principal.Components}.Equal(sname) &&
		types.RealmEqual(principal.Realm, realm)
}

func verifyAuthenticatorChecksum(raw types.Checksum, settings *Settings) (gssapi.AuthenticatorChecksum, bool, error) {
	return verifyAuthenticatorChecksumWithCBT(raw, settings, false)
}

func verifyAuthenticatorChecksumWithCBT(
	raw types.Checksum, settings *Settings, cbtAdvertised bool,
) (gssapi.AuthenticatorChecksum, bool, error) {
	var checksum gssapi.AuthenticatorChecksum
	if raw.CksumType == 0 && len(raw.Checksum) == 0 {
		if settings.ExtendedProtection() == ExtendedProtectionRequired {
			return checksum, false, errors.New("extended protection requires a GSSAPI authenticator checksum")
		}
		return checksum, false, nil
	}
	if raw.CksumType != chksumtype.GSSAPI {
		return checksum, false, fmt.Errorf("authenticator checksum type is %d, want %d", raw.CksumType, chksumtype.GSSAPI)
	}
	if err := checksum.Unmarshal(raw.Checksum); err != nil {
		return checksum, false, fmt.Errorf("invalid GSSAPI authenticator checksum: %w", err)
	}
	if checksum.Flags&gssapi.ContextFlagDeleg != 0 && (checksum.DelegationOption != 1 || len(checksum.Deleg) == 0) {
		return checksum, true, errors.New("GSSAPI delegation requires option 1 and a KRB_CRED")
	}
	return checksum, true, verifyChannelBindings(checksum, settings, cbtAdvertised)
}

func verifyChannelBindings(checksum gssapi.AuthenticatorChecksum, settings *Settings, cbtAdvertised bool) error {
	policy := settings.ExtendedProtection()
	if policy == ExtendedProtectionDisabled {
		return nil
	}
	bindings := settings.ChannelBindings()
	if bindings == nil {
		if policy == ExtendedProtectionRequired {
			return errors.New("extended protection requires acceptor channel bindings")
		}
		return nil
	}
	want, err := bindings.MD5Hash()
	if err != nil {
		return fmt.Errorf("compute acceptor channel bindings hash: %w", err)
	}
	var zero [md5.Size]byte
	bindingOptional := policy == ExtendedProtectionAllowed && !cbtAdvertised
	if bindingOptional && subtle.ConstantTimeCompare(checksum.Bnd[:], zero[:]) == 1 {
		return nil
	}
	if subtle.ConstantTimeCompare(checksum.Bnd[:], want[:]) != 1 {
		return errors.New("GSSAPI channel bindings do not match")
	}
	return nil
}

func authenticatorAdvertisesCBT(authorizationData types.AuthorizationData) (bool, error) {
	entries, err := authorizationData.EntriesOfType(adtype.ADAuthDataAPOptions)
	if err != nil {
		return false, fmt.Errorf("invalid authenticator authorization data: %w", err)
	}
	for _, entry := range entries {
		options, err := entry.GetADAuthDataAPOptions()
		if err != nil {
			return false, fmt.Errorf("invalid authenticator AP options: %w", err)
		}
		if msflags.APOptions(options)&msflags.KERB_AP_OPTIONS_CBT != 0 {
			return true, nil
		}
	}
	return false, nil
}

func extractDelegatedCredentials(
	checksum gssapi.AuthenticatorChecksum, key types.EncryptionKey,
) ([]*credentials.Credential, error) {
	var delegated messages.KRBCred
	if err := delegated.Unmarshal(checksum.Deleg); err != nil {
		return nil, fmt.Errorf("invalid delegated KRB_CRED: %w", err)
	}
	if err := delegated.DecryptEncPart(key); err != nil {
		return nil, fmt.Errorf("could not decrypt delegated KRB_CRED: %w", err)
	}
	if len(delegated.Tickets) == 0 || len(delegated.Tickets) != len(delegated.DecryptedEncPart.TicketInfo) {
		return nil, errors.New("delegated KRB_CRED ticket count does not match ticket-info count")
	}
	result := make([]*credentials.Credential, 0, len(delegated.Tickets))
	for i, ticket := range delegated.Tickets {
		info := delegated.DecryptedEncPart.TicketInfo[i]
		if !ticket.SName.Equal(info.SName) || !types.RealmEqual(ticket.Realm, info.SRealm) {
			return nil, fmt.Errorf("delegated KRB_CRED ticket %d does not match ticket-info", i)
		}
		ticketBytes, err := ticket.Marshal()
		if err != nil {
			return nil, fmt.Errorf("could not marshal delegated ticket %d: %w", i, err)
		}
		result = append(result, &credentials.Credential{
			Client:       credentials.Principal{Realm: info.PRealm, PrincipalName: info.PName},
			Server:       credentials.Principal{Realm: info.SRealm, PrincipalName: info.SName},
			Key:          info.Key,
			AuthTime:     info.AuthTime,
			StartTime:    info.StartTime,
			EndTime:      info.EndTime,
			RenewTill:    info.RenewTill,
			TicketFlags:  info.Flags,
			Addresses:    append([]types.HostAddress(nil), info.CAddr...),
			Ticket:       ticketBytes,
			IsSKey:       false,
			AuthData:     nil,
			SecondTicket: nil,
		})
	}
	return result, nil
}
