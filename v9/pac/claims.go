package pac

import (
	"encoding/hex"
	"errors"
	"fmt"

	"github.com/otuschhoff/gokrb5/v9/pac/internal/ndr"
	"github.com/otuschhoff/gokrb5/v9/pac/mstypes"
)

// decodeClaimsSet decodes the ClaimsSet carried by ClaimsSetMetadata.
//
// The logic mirrors mstypes.ClaimsSetMetadata.ClaimsSet, distributed under the
// repository's Apache-2.0 license, but decodes with the bounded PAC-internal
// NDR decoder: the upstream decoder allocates slices directly from untrusted
// wire counts, which permits a small malformed PAC to terminate the process
// through memory exhaustion.
func decodeClaimsSet(m *mstypes.ClaimsSetMetadata) (mstypes.ClaimsSet, error) {
	var c mstypes.ClaimsSet
	if len(m.ClaimsSetBytes) < 1 {
		return c, errors.New("no bytes available for ClaimsSet")
	}
	switch m.CompressionFormat {
	case mstypes.CompressionFormatLZNT1:
		return c, fmt.Errorf("ClaimsSet compressed, format LZNT1 not currently supported: %s",
			hex.EncodeToString(m.ClaimsSetBytes))
	case mstypes.CompressionFormatXPress:
		return c, fmt.Errorf("ClaimsSet compressed, format XPress not currently supported: %s",
			hex.EncodeToString(m.ClaimsSetBytes))
	case mstypes.CompressionFormatXPressHuff:
		decoded, err := mstypes.HuffmanDecode(m.ClaimsSetBytes)
		if err != nil {
			return c, fmt.Errorf("error deflating: %w", err)
		}
		m.ClaimsSetBytes = decoded
	}
	if err := ndr.NewDecoderBytes(m.ClaimsSetBytes).Decode(&c); err != nil {
		return c, fmt.Errorf("error decoding ClaimsSet: %w", err)
	}
	return c, nil
}
