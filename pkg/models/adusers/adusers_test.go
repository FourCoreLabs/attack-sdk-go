package adusers_test

import (
	"encoding/json/v2"
	"reflect"
	"testing"

	"github.com/fourcorelabs/attack-sdk-go/pkg/models/adusers"
)

func TestADUserDecodesUserID(t *testing.T) {
	t.Parallel()

	for _, test := range []struct {
		name string
		body string
		want *uint
	}{
		{name: "object", body: `{"user_id":{"Int64":7,"Valid":true}}`, want: new(uint(7))},
		{name: "null object", body: `{"user_id":{"Int64":0,"Valid":false}}`, want: nil},
		{name: "number", body: `{"user_id":7}`, want: new(uint(7))},
		{name: "null", body: `{"user_id":null}`, want: nil},
		{name: "absent", body: `{}`, want: nil},
	} {
		t.Run(test.name, func(t *testing.T) {
			t.Parallel()

			var got adusers.ADUser

			err := json.Unmarshal([]byte(test.body), &got)
			if err != nil || !reflect.DeepEqual(got.UserID, test.want) {
				t.Errorf("Unmarshal(%s) UserID = %v, %v, want %v", test.body, got.UserID, err, test.want)
			}
		})
	}
}

func TestADUserRejectsInvalidUserID(t *testing.T) {
	t.Parallel()

	for _, body := range []string{`{"user_id":"seven"}`, `{"user_id":-1}`, `{"user_id":{"Int64":"x","Valid":true}}`} {
		var got adusers.ADUser

		err := json.Unmarshal([]byte(body), &got)
		if err == nil {
			t.Errorf("Unmarshal(%s) error = nil, want decode error", body)
		}
	}
}
