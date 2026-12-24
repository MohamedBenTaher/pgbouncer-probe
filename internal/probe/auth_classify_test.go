package probe

import (
	"errors"
	"testing"
)

func TestClientAuthSucceeded(t *testing.T) {
	if !clientAuthSucceeded(nil) {
		t.Fatal("nil error means AuthenticationOk")
	}
	if clientAuthSucceeded(errors.New("failed SASL auth: FATAL: SASL authentication failed (SQLSTATE 08P01)")) {
		t.Fatal("SASL failure is a client auth reject")
	}
	if !clientAuthSucceeded(errors.New(`server error: FATAL: password authentication failed for user "expireduser" (SQLSTATE 28P01)`)) {
		t.Fatal("backend password failure means PgBouncer already accepted the client")
	}
	if clientAuthSucceeded(errors.New("dial error: timeout")) {
		t.Fatal("network timeout is not AuthenticationOk")
	}
}
