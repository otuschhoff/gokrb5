package client

import (
	"bytes"
	"context"
	"errors"
	"fmt"

	"github.com/otuschhoff/gokrb5/v9/iana/errorcode"
	"github.com/otuschhoff/gokrb5/v9/iana/flags"
	"github.com/otuschhoff/gokrb5/v9/iana/nametype"
	"github.com/otuschhoff/gokrb5/v9/iana/patype"
	"github.com/otuschhoff/gokrb5/v9/krberror"
	"github.com/otuschhoff/gokrb5/v9/messages"
	"github.com/otuschhoff/gokrb5/v9/types"
)

type s4uOptions struct {
	forwardable        *bool
	resourceBased      bool
	subjectCertificate []byte
}

// S4UOption configures an S4U2self or S4U2proxy request.
type S4UOption func(*s4uOptions)

// S4UWithForwardable controls the forwardable KDC option on an S4U request.
func S4UWithForwardable(forwardable bool) S4UOption {
	return func(options *s4uOptions) { options.forwardable = &forwardable }
}

// S4UWithResourceBasedDelegation requests resource-based constrained delegation.
func S4UWithResourceBasedDelegation() S4UOption {
	return func(options *s4uOptions) { options.resourceBased = true }
}

// S4UWithCertificate identifies the user with a DER-encoded X.509 certificate.
func S4UWithCertificate(certificate []byte) S4UOption {
	return func(options *s4uOptions) {
		options.subjectCertificate = append([]byte(nil), certificate...)
	}
}

// GetServiceTicketForUser obtains an S4U2self ticket for user to spn.
func (cl *Client) GetServiceTicketForUser(
	user types.PrincipalName,
	userRealm, spn string,
	optionFns ...S4UOption,
) (messages.Ticket, types.EncryptionKey, error) {
	return cl.GetServiceTicketForUserContext(context.Background(), user, userRealm, spn, optionFns...)
}

// GetServiceTicketForUserContext obtains an S4U2self ticket for user to spn
// using ctx for cancellation and deadline propagation.
func (cl *Client) GetServiceTicketForUserContext(
	ctx context.Context,
	user types.PrincipalName,
	userRealm, spn string,
	optionFns ...S4UOption,
) (messages.Ticket, types.EncryptionKey, error) {
	if userRealm == "" {
		userRealm = cl.credentials.Realm()
	}
	if ticket, key, ok := cl.GetCachedServiceTicketForUser(user, userRealm, spn); ok {
		return ticket, key, nil
	}
	flightKey := s4uCacheKey(user, userRealm, spn)
	res, err := cl.s4uFlight.Do(ctx, flightKey, func(flightCtx context.Context) (tgsFlightResult, error) {
		if ticket, key, ok := cl.GetCachedServiceTicketForUser(user, userRealm, spn); ok {
			return tgsFlightResult{ticket: ticket, key: key}, nil
		}
		options := applyS4UOptions(optionFns)
		service := types.NewPrincipalName(nametype.KRB_NT_PRINCIPAL, spn)
		tgt, tgtKey, err := cl.s4uRealmTGT(flightCtx, userRealm)
		if err != nil {
			return tgsFlightResult{}, fmt.Errorf(
				"obtain TGT for S4U2self user realm %s: %w", userRealm, err,
			)
		}
		reply, err := cl.s4u2SelfExchange(flightCtx, service, user, userRealm, userRealm, tgt, tgtKey, options)
		if err != nil {
			return tgsFlightResult{}, err
		}
		cl.addS4UCacheEntry(user, userRealm, spn, reply)
		return tgsFlightResult{ticket: reply.Ticket, key: reply.DecryptedEncPart.Key}, nil
	})
	if err != nil {
		return messages.Ticket{}, types.EncryptionKey{}, err //nolint:wrapcheck // singleflight transparently returns the callback's classified error.
	}
	res.key.KeyValue = bytes.Clone(res.key.KeyValue)
	return res.ticket, res.key, nil
}

// GetServiceTicketOnBehalfOf obtains an S4U2proxy ticket using evidence.
func (cl *Client) GetServiceTicketOnBehalfOf(
	evidence messages.Ticket,
	spn string,
	optionFns ...S4UOption,
) (messages.Ticket, types.EncryptionKey, error) {
	return cl.GetServiceTicketOnBehalfOfContext(context.Background(), evidence, spn, optionFns...)
}

// GetServiceTicketOnBehalfOfContext obtains an S4U2proxy ticket using evidence
// and ctx for cancellation and deadline propagation.
func (cl *Client) GetServiceTicketOnBehalfOfContext(
	ctx context.Context,
	evidence messages.Ticket,
	spn string,
	optionFns ...S4UOption,
) (messages.Ticket, types.EncryptionKey, error) {
	options := applyS4UOptions(optionFns)
	user, userRealm, identityKnown := cl.s4uIdentityForTicket(evidence)
	if identityKnown {
		if ticket, key, ok := cl.GetCachedServiceTicketForUser(user, userRealm, spn); ok {
			return ticket, key, nil
		}
	}
	target := types.NewPrincipalName(nametype.KRB_NT_PRINCIPAL, spn)
	targetRealm := cl.spnRealm(target)
	if targetRealm == "" {
		targetRealm = cl.credentials.Realm()
	}
	tgt, tgtKey, err := cl.s4uRealmTGT(ctx, targetRealm)
	if err != nil {
		return messages.Ticket{}, types.EncryptionKey{}, fmt.Errorf(
			"obtain TGT for S4U2proxy target realm %s: %w", targetRealm, err,
		)
	}
	reply, err := cl.s4u2ProxyExchange(ctx, target, targetRealm, tgt, tgtKey, evidence, options)
	if err != nil {
		return messages.Ticket{}, types.EncryptionKey{}, err
	}
	if identityKnown && (!reply.CName.Equal(user) || !types.RealmEqual(reply.CRealm, userRealm)) {
		return messages.Ticket{}, types.EncryptionKey{}, fmt.Errorf(
			"S4U2proxy reply identity %s@%s does not match evidence user %s@%s",
			reply.CName.PrincipalNameString(), reply.CRealm, user.PrincipalNameString(), userRealm,
		)
	}
	if !identityKnown {
		user, userRealm = reply.CName, reply.CRealm
	}
	cl.addS4UCacheEntry(user, userRealm, spn, reply)
	return reply.Ticket, reply.DecryptedEncPart.Key, nil
}

func applyS4UOptions(optionFns []S4UOption) s4uOptions {
	var options s4uOptions
	for _, option := range optionFns {
		if option != nil {
			option(&options)
		}
	}
	return options
}

func (cl *Client) s4uRealmTGT(ctx context.Context, realm string) (messages.Ticket, types.EncryptionKey, error) {
	homeRealm := cl.credentials.Realm()
	homeTGT, homeKey, err := cl.sessionTGTContext(ctx, homeRealm)
	if err != nil {
		return messages.Ticket{}, types.EncryptionKey{}, err
	}
	if types.RealmEqual(homeRealm, realm) {
		return homeTGT, homeKey, nil
	}
	tgs := types.PrincipalName{NameType: nametype.KRB_NT_SRV_INST, NameString: []string{tgtServiceName, realm}}
	_, reply, err := cl.TGSREQGenerateAndExchangeContext(ctx, tgs, homeRealm, homeTGT, homeKey, false)
	if err != nil {
		return messages.Ticket{}, types.EncryptionKey{}, err
	}
	return reply.Ticket, reply.DecryptedEncPart.Key, nil
}

func (cl *Client) s4u2SelfExchange(
	ctx context.Context,
	service, user types.PrincipalName,
	userRealm, kdcRealm string,
	tgt messages.Ticket,
	sessionKey types.EncryptionKey,
	options s4uOptions,
) (messages.TGSRep, error) {
	paForUserOnly := false
	subjectCertificate := append([]byte(nil), options.subjectCertificate...)
	defer clear(subjectCertificate)
	for referral := 0; referral <= maxExchangeReferrals; referral++ {
		var tgsOptions messages.TGSReqOptions
		tgsOptions.Forwardable = options.forwardable
		requestOptions := messages.S4U2SelfReqOptions{
			TGSReqOptions:      tgsOptions,
			SubjectCertificate: subjectCertificate,
			PAForUserOnly:      paForUserOnly,
		}
		request, err := messages.NewS4U2SelfTGSReq(
			cl.credentials.CName(), kdcRealm, cl.config, tgt, sessionKey, service, user, userRealm, requestOptions,
		)
		if err != nil {
			return messages.TGSRep{}, fmt.Errorf("build S4U2self request: %w", err)
		}
		reply, retry, err := cl.exchangeS4USelfRequest(
			ctx, request, kdcRealm, sessionKey, paForUserOnly, options.forwardable,
		)
		if err != nil {
			return messages.TGSRep{}, err
		}
		if retry {
			paForUserOnly = true
			continue
		}
		if normalizeErr := normalizeS4UUser(
			reply, request, sessionKey, &user, &userRealm, &subjectCertificate,
		); normalizeErr != nil {
			return messages.TGSRep{}, normalizeErr
		}
		if !isReferralReply(reply, request) {
			return validateS4USelfReply(reply, user, userRealm)
		}
		kdcRealm, err = s4uReferralRealm(reply)
		if err != nil {
			return messages.TGSRep{}, fmt.Errorf("decode S4U2self referral realm: %w", err)
		}
		tgt, sessionKey = reply.Ticket, reply.DecryptedEncPart.Key
	}
	return messages.TGSRep{}, errors.New("S4U2self maximum number of referrals exceeded")
}

// exchangeS4USelfRequest reports whether to retry with PA-FOR-USER only.
func (cl *Client) exchangeS4USelfRequest(
	ctx context.Context,
	request messages.TGSReq,
	realm string,
	sessionKey types.EncryptionKey,
	paForUserOnly bool,
	forwardable *bool,
) (messages.TGSRep, bool, error) {
	reply, err := cl.exchangeS4URequest(ctx, request, realm, sessionKey)
	canFallback := !paForUserOnly && request.PAData.Contains(patype.PA_S4U_X509_USER)
	if err != nil {
		if canFallback && isKDCError(err, errorcode.KDC_ERR_PADATA_TYPE_NOSUPP) {
			return reply, true, nil
		}
		return reply, false, classifyS4UError(err, false)
	}
	retry := canFallback && !isReferralReply(reply, request) && missingS4UForwardable(reply, forwardable)
	return reply, retry, nil
}

func missingS4UForwardable(reply messages.TGSRep, forwardable *bool) bool {
	return forwardable != nil && *forwardable && !types.IsFlagSet(&reply.DecryptedEncPart.Flags, flags.Forwardable)
}

func normalizeS4UUser(
	reply messages.TGSRep,
	request messages.TGSReq,
	sessionKey types.EncryptionKey,
	user *types.PrincipalName,
	realm *string,
	certificate *[]byte,
) error {
	if !request.PAData.Contains(patype.PA_S4U_X509_USER) {
		return nil
	}
	replyPAData := types.PADataSequence(reply.PAData)
	if !replyPAData.Contains(patype.PA_S4U_X509_USER) {
		return errors.New("S4U2self reply omitted PA-S4U-X509-USER")
	}
	normalized, err := reply.VerifyS4UX509UserReply(request, sessionKey)
	if err != nil {
		return fmt.Errorf("verify PA-S4U-X509-USER reply: %w", err)
	}
	*user, *realm, *certificate = normalized.CName, normalized.CRealm, nil
	return nil
}

func validateS4USelfReply(reply messages.TGSRep, user types.PrincipalName, userRealm string) (messages.TGSRep, error) {
	if !reply.CName.Equal(user) || !types.RealmEqual(reply.CRealm, userRealm) {
		return messages.TGSRep{}, fmt.Errorf(
			"S4U2self reply identity %s@%s does not match requested user %s@%s",
			reply.CName.PrincipalNameString(), reply.CRealm, user.PrincipalNameString(), userRealm,
		)
	}
	return reply, nil
}

func s4uReferralRealm(reply messages.TGSRep) (string, error) {
	components := reply.Ticket.SName.NameString
	var fallbackRealm string
	if len(components) > 0 {
		fallbackRealm = components[len(components)-1]
	}
	return referralRealm(reply.DecryptedEncPart.EncPAData, fallbackRealm)
}

func (cl *Client) s4u2ProxyExchange(
	ctx context.Context,
	target types.PrincipalName,
	kdcRealm string,
	tgt messages.Ticket,
	sessionKey types.EncryptionKey,
	evidence messages.Ticket,
	options s4uOptions,
) (messages.TGSRep, error) {
	for referral := 0; referral <= maxExchangeReferrals; referral++ {
		requestOptions := cl.tgsReqOptions(kdcRealm)
		requestOptions.Forwardable = options.forwardable
		if options.resourceBased {
			requestOptions.PACOptions = append(requestOptions.PACOptions, flags.PACOptionResourceBasedConstrainedDelegation)
		}
		request, err := messages.NewS4U2ProxyTGSReq(
			cl.credentials.CName(), kdcRealm, cl.config, tgt, sessionKey, target, evidence, requestOptions,
		)
		if err != nil {
			return messages.TGSRep{}, fmt.Errorf("build S4U2proxy request: %w", err)
		}
		reply, err := cl.exchangeS4URequest(ctx, request, kdcRealm, sessionKey)
		if err != nil {
			return messages.TGSRep{}, classifyS4UError(err, true)
		}
		if !isReferralReply(reply, request) {
			return reply, nil
		}
		kdcRealm, err = s4uReferralRealm(reply)
		if err != nil {
			return messages.TGSRep{}, fmt.Errorf("decode S4U2proxy referral realm: %w", err)
		}
		tgt, sessionKey, evidence = reply.Ticket, reply.DecryptedEncPart.Key, reply.Ticket
	}
	return messages.TGSRep{}, errors.New("S4U2proxy maximum number of referrals exceeded")
}

func (cl *Client) exchangeS4URequest(
	ctx context.Context,
	request messages.TGSReq,
	realm string,
	sessionKey types.EncryptionKey,
) (messages.TGSRep, error) {
	requestBytes, err := request.Marshal()
	if err != nil {
		return messages.TGSRep{}, krberror.Wrap(krberror.ErrEncoding, err, "marshal S4U TGS-REQ")
	}
	replyBytes, err := cl.sendKDCRequestContext(ctx, requestBytes, realm)
	if err != nil {
		return messages.TGSRep{}, err
	}
	var reply messages.TGSRep
	if err := reply.Unmarshal(replyBytes); err != nil {
		return reply, krberror.Wrap(krberror.ErrEncoding, err, "decode S4U TGS-REP")
	}
	if err := reply.DecryptEncPart(sessionKey); err != nil {
		return reply, krberror.Wrap(krberror.ErrDecrypting, err, "decrypt S4U TGS-REP")
	}
	ok, verifyErr := reply.VerifyS4U(cl.config, request)
	if verifyErr != nil {
		return reply, krberror.Wrap(krberror.ErrKRBMsg, verifyErr, "verify S4U TGS-REP")
	}
	if !ok {
		return reply, errors.New("S4U TGS-REP verification failed")
	}
	return reply, nil
}

func isReferralReply(reply messages.TGSRep, request messages.TGSReq) bool {
	server := reply.Ticket.SName
	return len(server.NameString) > 1 && server.NameString[0] == tgtServiceName && !server.Equal(request.ReqBody.SName)
}

func isKDCError(err error, code int32) bool {
	kdcError, ok := errors.AsType[messages.KRBError](err)
	return ok && kdcError.ErrorCode == code
}

func classifyS4UError(err error, proxy bool) error {
	kdcError, ok := errors.AsType[messages.KRBError](err)
	if !ok {
		return err
	}
	switch kdcError.ErrorCode {
	case errorcode.KDC_ERR_BADOPTION, errorcode.KDC_ERR_POLICY:
		kind := krberror.ErrProtocolTransitionNotPermitted
		if proxy {
			kind = krberror.ErrDelegationNotPermitted
		}
		return krberror.PolicyError{Kind: kind, Cause: err}
	default:
		return err
	}
}
