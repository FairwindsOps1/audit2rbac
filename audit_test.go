package audit2rbac

import (
	"testing"

	"github.com/stretchr/testify/assert"
)

func Test_mapReplace(t *testing.T) {
	type args struct {
		mapInput map[string]string
		template string
		value    string
	}
	tests := []struct {
		name string
		args args
		want map[string]string
	}{
		{
			name: "test1",
			args: args{
				mapInput: map[string]string{
					"key1": "${user}",
				},
				template: "${user}",
				value:    "farglebargle",
			},
			want: map[string]string{
				"key1": "farglebargle",
			},
		},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			got := mapReplace(tt.args.mapInput, tt.args.template, tt.args.value)
			assert.EqualValues(t, tt.want, got)
		})
	}
}
