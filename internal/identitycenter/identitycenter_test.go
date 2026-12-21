package identitycenter

import (
	"testing"

	"github.com/aws/aws-sdk-go-v2/aws"
	"github.com/aws/aws-sdk-go-v2/service/identitystore/types"

	"github.com/kgns/gws-identitycenter-sync/internal/model"
)

func TestPhotoRoundTrip(t *testing.T) {
	want := model.Photo{URL: "https://lh3.example/p", ETag: "e1"}
	if got := photoFromIC([]types.Photo{toICPhoto(want)}); got != want {
		t.Fatalf("round trip: got %+v, want %+v", got, want)
	}
}

func TestPhotoFromICPrefersPrimaryAndIgnoresForeignDisplay(t *testing.T) {
	got := photoFromIC([]types.Photo{
		{Value: aws.String("https://other"), Display: aws.String("a photo")},
		{Value: aws.String("https://primary"), Display: aws.String("someone's caption"), Primary: true},
	})
	if got.URL != "https://primary" || got.ETag != "" {
		t.Fatalf("expected the primary photo without an ETag, got %+v", got)
	}
	if got := photoFromIC(nil); got != (model.Photo{}) {
		t.Fatalf("no photos should yield none, got %+v", got)
	}
}

func TestAttrOpsPhoto(t *testing.T) {
	ops := attrOps(model.User{GivenName: "J", FamilyName: "D", Photo: model.Photo{URL: "https://lh3.example/p"}}, false)
	found := false
	for _, op := range ops {
		if aws.ToString(op.AttributePath) == "photos" {
			found = true
		}
	}
	if !found {
		t.Fatal("a user with a photo should get a photos operation")
	}
	for _, op := range attrOps(model.User{GivenName: "J", FamilyName: "D"}, false) {
		if aws.ToString(op.AttributePath) == "photos" {
			t.Fatal("a user without a photo must not get a photos operation")
		}
	}
}
