package pac

import (
	"fmt"

	"github.com/otuschhoff/gokrb5/v9/pac/internal/ndr"
	"github.com/otuschhoff/gokrb5/v9/pac/mstypes"
)

// Claims reference: https://msdn.microsoft.com/en-us/library/hh553895.aspx

// ClientClaimsInfo implements https://msdn.microsoft.com/en-us/library/hh536365.aspx
type ClientClaimsInfo struct {
	ClaimsSetMetadata mstypes.ClaimsSetMetadata
	ClaimsSet         mstypes.ClaimsSet
}

// Unmarshal bytes into the ClientClaimsInfo struct
func (k *ClientClaimsInfo) Unmarshal(b []byte) error {
	var err error
	dec := ndr.NewDecoderBytes(b)
	m := new(mstypes.ClaimsSetMetadata)
	err = dec.Decode(m)
	if err != nil {
		err = fmt.Errorf("error unmarshaling ClientClaimsInfo ClaimsSetMetadata: %w", err)
		return err
	}
	k.ClaimsSetMetadata = *m
	k.ClaimsSet, err = decodeClaimsSet(&k.ClaimsSetMetadata)
	if err != nil {
		err = fmt.Errorf("error unmarshaling ClientClaimsInfo ClaimsSet: %w", err)
	}
	return err
}
