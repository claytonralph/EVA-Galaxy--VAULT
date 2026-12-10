package quantum

// Laboratory sizes for the pinned X-Wing HPKE suite and 32-byte payload.
// These are not public archive format identifiers.
const (
	LabPublicKeyBytes  = 1216
	LabPrivateKeyBytes = 32
	LabFileKeyBytes    = 32
	LabEnvelopeBytes   = 1120 + LabFileKeyBytes + 16
	labSlotLimit       = 16
)
