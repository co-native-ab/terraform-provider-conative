package nsgrule

// Kind says which of the user-visible failures of a claim happened.
type Kind int

const (
	// KindOther is any failure without a more specific kind.
	KindOther Kind = iota
	// KindPriority means no priority could be claimed: none is free, a Deny rule of the
	// direction is in the claim range, or the attempts or the time ran out.
	KindPriority
	// KindRejected means Azure refused the rule or its operation failed, with an answer
	// the claim does not retry.
	KindRejected
	// KindNameTaken means a rule of the same name exists that the claim cannot adopt.
	KindNameTaken
	// KindReadNSG means the network security group could not be read.
	KindReadNSG
)

// ClaimError is a failed claim. Its text and its unwrap chain are those of Err.
type ClaimError struct {
	Kind Kind
	Err  error
}

func (e *ClaimError) Error() string { return e.Err.Error() }
func (e *ClaimError) Unwrap() error { return e.Err }
