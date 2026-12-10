package revoke

import (
	"context"
	"encoding/json"
	"errors"
	"testing"

	"github.com/aws/aws-sdk-go-v2/aws"
	"github.com/aws/aws-sdk-go-v2/service/lambda"
	lambdatypes "github.com/aws/aws-sdk-go-v2/service/lambda/types"
)

type fakeLambda struct {
	in  *lambda.InvokeInput
	out *lambda.InvokeOutput
	err error
}

func (f *fakeLambda) Invoke(_ context.Context, in *lambda.InvokeInput, _ ...func(*lambda.Options)) (*lambda.InvokeOutput, error) {
	f.in = in
	return f.out, f.err
}

func TestInvokerSuccess(t *testing.T) {
	payload, _ := json.Marshal(Response{Added: 1, Denied: 1, Updated: true})
	f := &fakeLambda{out: &lambda.InvokeOutput{Payload: payload}}
	if err := NewInvoker(f, "revoker").Revoke(context.Background(), []User{{UserID: alice}}); err != nil {
		t.Fatal(err)
	}
	if f.in.InvocationType != lambdatypes.InvocationTypeRequestResponse {
		t.Fatalf("must invoke synchronously, got %q", f.in.InvocationType)
	}
	var req Request
	if err := json.Unmarshal(f.in.Payload, &req); err != nil || len(req.Users) != 1 || req.Users[0].UserID != alice {
		t.Fatalf("unexpected request payload: %s (%v)", f.in.Payload, err)
	}
}

func TestInvokerFailures(t *testing.T) {
	partial, _ := json.Marshal(Response{Added: 1})
	cases := map[string]*fakeLambda{
		"invoke error":   {err: errors.New("throttled")},
		"function error": {out: &lambda.InvokeOutput{FunctionError: aws.String("Unhandled"), Payload: []byte(`{"errorMessage":"boom"}`)}},
		"bad payload":    {out: &lambda.InvokeOutput{Payload: []byte(`not json`)}},
		"partial apply":  {out: &lambda.InvokeOutput{Payload: partial}},
	}
	for name, f := range cases {
		if err := NewInvoker(f, "revoker").Revoke(context.Background(), []User{{UserID: alice}, {UserID: bob}}); err == nil {
			t.Errorf("%s: expected an error", name)
		}
	}
}
