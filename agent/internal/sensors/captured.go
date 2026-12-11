// Copyright 2026 The f0_hpot Authors
// SPDX-License-Identifier: Apache-2.0

package sensors

// CapturedFields are the trigger-detail keys that carry a captured
// credential: the SSH sensor's attempted password, and the hashcat line the
// SMB, SMB1 and RDP sensors build from an NTLM or legacy exchange. The
// console seals these at ingest and shows them only to those allowed to
// reveal them. A sensor that sends a credential under any other key is
// caught by TestSensorsEmitNoUnlistedCredentialField.
//
// Keep in step with CAPTURED_CREDENTIAL_FIELDS in packages/shared/src/security.ts.
var CapturedFields = []string{"password", "hashcat"}
