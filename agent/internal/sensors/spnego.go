// Copyright 2026 The f0_hpot Authors
// SPDX-License-Identifier: Apache-2.0

package sensors

// The server side of SPNEGO (RFC 4178) as SMB and CredSSP use it, offering
// NTLMSSP only. Every token is built with derTLV, so its lengths stay valid
// DER whatever the size of the NTLM message inside: the hand-built wrappers
// these replace wrote one-byte lengths and broke past 127 bytes.

// ntlmOID is the NTLMSSP mechanism OID as a DER element.
var ntlmOID = []byte{0x06, 0x0a, 0x2b, 0x06, 0x01, 0x04, 0x01, 0x82, 0x37, 0x02, 0x02, 0x0a}

// spnegoOID is the SPNEGO mechanism OID as a DER element.
var spnegoOID = []byte{0x06, 0x06, 0x2b, 0x06, 0x01, 0x05, 0x05, 0x02}

// negState values of a NegTokenResp (RFC 4178 4.2.2).
const (
	negStateAcceptCompleted  = 0x00
	negStateAcceptIncomplete = 0x01
)

// spnegoServerInit is the NegTokenInit a server sends unprompted (in the
// SMB negotiate response), offering NTLMSSP as its only mechanism:
// 60 { spnegoOID, a0 { 30 { a0 { 30 { ntlmOID } } } } }.
func spnegoServerInit() []byte {
	mechTypes := derTLV(0xa0, derTLV(0x30, ntlmOID))
	init := derTLV(0xa0, derTLV(0x30, mechTypes))
	return derTLV(0x60, concatBytes(spnegoOID, init))
}

// negTokenResp renders a1 { 30 { fields } }. It is nil when a field is nil
// (one that did not fit derTLV) or the fields together do not fit: a token
// that silently dropped its content would still look well formed.
func negTokenResp(fields ...[]byte) []byte {
	for _, f := range fields {
		if f == nil {
			return nil
		}
	}
	return derWrap(0xa1, derTLV(0x30, concatBytes(fields...)))
}

// derWrap is derTLV over an element that may have failed: nil stays nil.
func derWrap(tag byte, inner []byte) []byte {
	if inner == nil {
		return nil
	}
	return derTLV(tag, inner)
}

func negStateField(state byte) []byte {
	return derTLV(0xa0, derTLV(0x0a, []byte{state}))
}

// spnegoSelectNTLM is the NegTokenResp that selects NTLMSSP and asks for
// more: negState accept-incomplete, supportedMech NTLMSSP.
func spnegoSelectNTLM() []byte {
	return negTokenResp(negStateField(negStateAcceptIncomplete), derTLV(0xa1, ntlmOID))
}

// spnegoChallenge is spnegoSelectNTLM carrying the NTLM CHALLENGE as its
// responseToken, or nil when the message is too long for one.
func spnegoChallenge(ntlm []byte) []byte {
	return negTokenResp(
		negStateField(negStateAcceptIncomplete),
		derTLV(0xa1, ntlmOID),
		derWrap(0xa2, derTLV(0x04, ntlm)),
	)
}

// spnegoContinue is the NegTokenResp carrying the NTLM CHALLENGE once
// NTLMSSP has been selected: negState accept-incomplete and the
// responseToken, without supportedMech, which only the first reply
// carries (RFC 4178 4.2.2). Nil when the message is too long for one.
func spnegoContinue(ntlm []byte) []byte {
	return negTokenResp(negStateField(negStateAcceptIncomplete), derWrap(0xa2, derTLV(0x04, ntlm)))
}

// spnegoAccept is the NegTokenResp that ends the exchange: accept-completed.
func spnegoAccept() []byte {
	return negTokenResp(negStateField(negStateAcceptCompleted))
}

// spnegoWrapped reports whether a security blob is SPNEGO (a NegTokenInit
// behind its GSS-API header, 60, or a NegTokenResp, a1) rather than a raw
// NTLM message.
func spnegoWrapped(blob []byte) bool {
	return len(blob) > 0 && (blob[0] == 0x60 || blob[0] == 0xa1)
}

func concatBytes(parts ...[]byte) []byte {
	n := 0
	for _, p := range parts {
		n += len(p)
	}
	out := make([]byte, 0, n)
	for _, p := range parts {
		out = append(out, p...)
	}
	return out
}
