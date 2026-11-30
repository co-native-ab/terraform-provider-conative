// Package nsgrule holds the rules for Allow security rules that pick their own priority:
// parsing rule and network security group IDs, comparing rule bodies, deciding what one
// claim attempt does from a snapshot of the network security group, classifying Azure's
// answers, and the claim loop that ties these together over a network.Client.
//
// Everything except the claim loop is pure. The loop takes its sleep and jitter as
// functions, so tests never wait.
package nsgrule
