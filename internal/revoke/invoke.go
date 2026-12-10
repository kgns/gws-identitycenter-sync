package revoke

import (
	"context"
	"encoding/json"
	"fmt"

	"github.com/aws/aws-sdk-go-v2/aws"
	"github.com/aws/aws-sdk-go-v2/service/lambda"
	lambdatypes "github.com/aws/aws-sdk-go-v2/service/lambda/types"
)

// LambdaAPI is the subset of the Lambda client used.
type LambdaAPI interface {
	Invoke(context.Context, *lambda.InvokeInput, ...func(*lambda.Options)) (*lambda.InvokeOutput, error)
}

// Invoker calls the revoker Lambda synchronously, so the caller only goes on (for
// example, deletes the user) once the deny is in place.
type Invoker struct {
	api      LambdaAPI
	function string
}

func NewInvoker(api LambdaAPI, function string) *Invoker {
	return &Invoker{api: api, function: function}
}

// Revoke sends users to the revoker and returns an error unless it applied them.
func (i *Invoker) Revoke(ctx context.Context, users []User) error {
	payload, err := json.Marshal(Request{Users: users})
	if err != nil {
		return fmt.Errorf("marshal revoke request: %w", err)
	}
	out, err := i.api.Invoke(ctx, &lambda.InvokeInput{
		FunctionName:   &i.function,
		InvocationType: lambdatypes.InvocationTypeRequestResponse,
		Payload:        payload,
	})
	if err != nil {
		return fmt.Errorf("invoke revoker %s: %w", i.function, err)
	}
	if out.FunctionError != nil {
		return fmt.Errorf("revoker %s failed (%s): %s", i.function, aws.ToString(out.FunctionError), out.Payload)
	}
	var resp Response
	if err := json.Unmarshal(out.Payload, &resp); err != nil {
		return fmt.Errorf("parse revoker response: %w", err)
	}
	if resp.Added != len(users) {
		return fmt.Errorf("revoker %s applied %d of %d users", i.function, resp.Added, len(users))
	}
	return nil
}
