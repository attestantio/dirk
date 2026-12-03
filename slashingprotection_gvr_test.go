// Copyright © 2026 Attestant Limited.
// Licensed under the Apache License, Version 2.0 (the "License");
// you may not use this file except in compliance with the License.
// You may obtain a copy of the License at
//
//     http://www.apache.org/licenses/LICENSE-2.0
//
// Unless required by applicable law or agreed to in writing, software
// distributed under the License is distributed on an "AS IS" BASIS,
// WITHOUT WARRANTIES OR CONDITIONS OF ANY KIND, either express or implied.
// See the License for the specific language governing permissions and
// limitations under the License.

package main

import (
	"context"
	"testing"

	"github.com/rs/zerolog"
	"github.com/spf13/viper"
	"github.com/stretchr/testify/require"
)

func TestStoreSlashingProtectionGenesisValidatorsRoot(t *testing.T) {
	zerolog.SetGlobalLevel(zerolog.Disabled)
	tests := []struct {
		name     string
		config   string
		imported string
		err      string
	}{
		{
			name:     "Identical",
			config:   "0xabcdef0000000000000000000000000000000000000000000000000000000001",
			imported: "0xabcdef0000000000000000000000000000000000000000000000000000000001",
		},
		{
			name:     "ImportedUpperCase",
			config:   "0xabcdef0000000000000000000000000000000000000000000000000000000001",
			imported: "0xABCDEF0000000000000000000000000000000000000000000000000000000001",
		},
		{
			name:     "ConfigUpperCase",
			config:   "0xABCDEF0000000000000000000000000000000000000000000000000000000001",
			imported: "0xabcdef0000000000000000000000000000000000000000000000000000000001",
		},
		{
			name:     "ConfigWithoutPrefix",
			config:   "abcdef0000000000000000000000000000000000000000000000000000000001",
			imported: "0xabcdef0000000000000000000000000000000000000000000000000000000001",
		},
		{
			name:     "Different",
			config:   "0xabcdef0000000000000000000000000000000000000000000000000000000001",
			imported: "0xabcdef0000000000000000000000000000000000000000000000000000000002",
			err:      "genesis validators root incorrect; expected 0xabcdef0000000000000000000000000000000000000000000000000000000001, found 0xabcdef0000000000000000000000000000000000000000000000000000000002",
		},
		{
			name:     "ImportedInvalid",
			config:   "0xabcdef0000000000000000000000000000000000000000000000000000000001",
			imported: "0xinvalid",
			err:      "genesis validators root incorrect; expected 0xabcdef0000000000000000000000000000000000000000000000000000000001, found 0xinvalid",
		},
	}

	for _, test := range tests {
		t.Run(test.name, func(t *testing.T) {
			viper.Reset()
			defer viper.Reset()
			viper.Set("storage-path", t.TempDir())
			viper.Set("genesis-validators-root", test.config)

			ctx, cancel := context.WithCancel(context.Background())
			defer cancel()
			err := storeSlashingProtection(ctx, &SlashingProtection{
				Metadata: &SlashingProtectionMetadata{
					InterchangeFormatVersion: "5",
					GenesisValidatorsRoot:    test.imported,
				},
				Data: []*SlashingProtectionData{},
			})
			if test.err != "" {
				require.EqualError(t, err, test.err)
			} else {
				require.NoError(t, err)
			}
		})
	}
}
