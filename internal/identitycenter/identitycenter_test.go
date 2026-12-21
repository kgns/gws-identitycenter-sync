package identitycenter

import (
	"context"
	"errors"
	"fmt"
	"io"
	"log/slog"
	"testing"

	"github.com/aws/aws-sdk-go-v2/aws"
	"github.com/aws/aws-sdk-go-v2/service/identitystore"
	"github.com/aws/aws-sdk-go-v2/service/identitystore/types"

	"github.com/kgns/gws-identitycenter-sync/internal/google"
	"github.com/kgns/gws-identitycenter-sync/internal/model"
)

func TestPhotoRoundTrip(t *testing.T) {
	want := model.Photo{URL: "https://lh3.example/p=s96-c", ETag: "e1"}
	written := toICPhoto(want)
	if v := aws.ToString(written.Value); v != want.URL+PhotoFileSuffix {
		t.Fatalf("written value %q, want the URL with %q", v, PhotoFileSuffix)
	}
	if got := photoFromIC([]types.Photo{written}); got != want {
		t.Fatalf("round trip: got %+v, want %+v", got, want)
	}
}

func TestPhotoValue(t *testing.T) {
	for in, want := range map[string]string{
		"https://lh3.example/a=s96-c":        "https://lh3.example/a=s96-c#.png",
		"https://example.com/p.JPG":          "https://example.com/p.JPG",
		"https://example.com/p.png":          "https://example.com/p.png",
		"https://example.com/p.jpeg":         "https://example.com/p.jpeg",
		"https://example.com/p.gif":          "https://example.com/p.gif",
		"https://example.com/p.webp":         "https://example.com/p.webp#.png",
		"https://example.com/avatar?s=96#me": "https://example.com/avatar?s=96#me#.png",
	} {
		if got := photoValue(in); got != want {
			t.Errorf("photoValue(%q) = %q, want %q", in, got, want)
		}
	}
}

func TestPhotoSuffixFitsGoogleLimit(t *testing.T) {
	if google.MaxPhotoURL+len(PhotoFileSuffix) != 1024 {
		t.Fatalf("google.MaxPhotoURL (%d) plus %q must be Identity Center's 1024", google.MaxPhotoURL, PhotoFileSuffix)
	}
}

func TestPhotoFromICKeepsSuffixOnForeignPhoto(t *testing.T) {
	got := photoFromIC([]types.Photo{{Value: aws.String("https://other/p#.png"), Primary: true}})
	if got.URL != "https://other/p#.png" {
		t.Fatalf("a photo this sync did not write keeps its value, got %+v", got)
	}
}

// fakeUsers records the user writes and refuses every one that carries a photo.
type fakeUsers struct {
	API
	creates []*identitystore.CreateUserInput
	updates [][]types.AttributeOperation
	other   error
}

var photoRefused = &types.ValidationException{Message: aws.String("photos: The photo file type is not supported.")}

func (f *fakeUsers) CreateUser(_ context.Context, in *identitystore.CreateUserInput, _ ...func(*identitystore.Options)) (*identitystore.CreateUserOutput, error) {
	f.creates = append(f.creates, in)
	if f.other != nil {
		return nil, f.other
	}
	if in.Photos != nil {
		return nil, photoRefused
	}
	return &identitystore.CreateUserOutput{UserId: aws.String("u-1")}, nil
}

func (f *fakeUsers) UpdateUser(_ context.Context, in *identitystore.UpdateUserInput, _ ...func(*identitystore.Options)) (*identitystore.UpdateUserOutput, error) {
	f.updates = append(f.updates, in.Operations)
	if f.other != nil {
		return nil, f.other
	}
	for _, op := range in.Operations {
		if aws.ToString(op.AttributePath) == "photos" {
			return nil, fmt.Errorf("wrapped: %w", photoRefused)
		}
	}
	return &identitystore.UpdateUserOutput{}, nil
}

var withPhoto = model.User{PrimaryEmail: "j@example.com", GivenName: "J", FamilyName: "D", Photo: model.Photo{URL: "https://lh3.example/p"}}

func TestRefusedPhotoDoesNotBlockTheUser(t *testing.T) {
	f := &fakeUsers{}
	c := New(f, "d-1", false, slog.New(slog.NewTextHandler(io.Discard, nil)))
	ctx := context.Background()

	id, err := c.CreateUser(ctx, withPhoto)
	if err != nil || id != "u-1" {
		t.Fatalf("create: id %q, err %v", id, err)
	}
	if len(f.creates) != 2 || f.creates[1].Photos != nil {
		t.Fatalf("create should be retried once without the photo, got %d calls", len(f.creates))
	}

	if err := c.UpdateUser(ctx, "u-1", withPhoto); err != nil {
		t.Fatalf("update: %v", err)
	}
	if err := c.RenameUser(ctx, "u-1", withPhoto); err != nil {
		t.Fatalf("rename: %v", err)
	}
	if len(f.updates) != 4 {
		t.Fatalf("update and rename should each be retried once, got %d calls", len(f.updates))
	}
	for _, op := range f.updates[3] {
		if aws.ToString(op.AttributePath) == "photos" {
			t.Fatal("the retry must leave the photo out")
		}
	}
}

func TestOtherErrorsAreNotRetried(t *testing.T) {
	f := &fakeUsers{other: errors.New("throttled")}
	c := New(f, "d-1", false, slog.New(slog.NewTextHandler(io.Discard, nil)))
	if _, err := c.CreateUser(context.Background(), withPhoto); err == nil || len(f.creates) != 1 {
		t.Fatalf("create: err %v after %d calls", err, len(f.creates))
	}
	if err := c.UpdateUser(context.Background(), "u-1", withPhoto); err == nil || len(f.updates) != 1 {
		t.Fatalf("update: err %v after %d calls", err, len(f.updates))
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
