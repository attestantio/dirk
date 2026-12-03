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
	"time"

	"github.com/attestantio/dirk/rules"
	standardrules "github.com/attestantio/dirk/rules/standard"
	"github.com/rs/zerolog"
	"github.com/spf13/viper"
	"github.com/stretchr/testify/require"
)

// openRules opens the rules service, waiting for a previous user of the store to close it.
func openRules(ctx context.Context, t *testing.T, storagePath string) *standardrules.Service {
	t.Helper()
	var err error
	for range 100 {
		var svc *standardrules.Service
		svc, err = standardrules.New(ctx, standardrules.WithStoragePath(storagePath))
		if err == nil {
			return svc
		}
		time.Sleep(50 * time.Millisecond)
	}
	require.NoError(t, err)

	return nil
}

func TestStoreSlashingProtectionKeepsHighestValues(t *testing.T) {
	zerolog.SetGlobalLevel(zerolog.Disabled)
	gvr := "0x0000000000000000000000000000000000000000000000000000000000000001"
	pubKeyHex := "0xa99a76ed7796f7be22d5b7e85deeb7c5677e88e511e0b337618f8c4eb61349b4bf2d153f649f7b53359fe8b94a38e44c"
	var pubKey [48]byte
	copy(pubKey[:], []byte{
		0xa9, 0x9a, 0x76, 0xed, 0x77, 0x96, 0xf7, 0xbe, 0x22, 0xd5, 0xb7, 0xe8, 0x5d, 0xee, 0xb7, 0xc5,
		0x67, 0x7e, 0x88, 0xe5, 0x11, 0xe0, 0xb3, 0x37, 0x61, 0x8f, 0x8c, 0x4e, 0xb6, 0x13, 0x49, 0xb4,
		0xbf, 0x2d, 0x15, 0x3f, 0x64, 0x9f, 0x7b, 0x53, 0x35, 0x9f, 0xe8, 0xb9, 0x4a, 0x38, 0xe4, 0x4c,
	})

	tests := []struct {
		name     string
		existing *rules.SlashingProtection
		imported *SlashingProtectionData
		expected *rules.SlashingProtection
	}{
		{
			name: "ImportedAttestationNewer",
			existing: &rules.SlashingProtection{
				HighestProposedSlot:        100,
				HighestAttestedSourceEpoch: 10,
				HighestAttestedTargetEpoch: 11,
			},
			imported: &SlashingProtectionData{
				PublicKey:          pubKeyHex,
				SignedBlocks:       []*SlashingProtectionProposal{{Slot: "50"}},
				SignedAttestations: []*SlashingProtectionAttestation{{SourceEpoch: "12", TargetEpoch: "13"}},
			},
			expected: &rules.SlashingProtection{
				HighestProposedSlot:        100,
				HighestAttestedSourceEpoch: 12,
				HighestAttestedTargetEpoch: 13,
			},
		},
		{
			name: "ImportedProposalNewer",
			existing: &rules.SlashingProtection{
				HighestProposedSlot:        -1,
				HighestAttestedSourceEpoch: 12,
				HighestAttestedTargetEpoch: 13,
			},
			imported: &SlashingProtectionData{
				PublicKey:          pubKeyHex,
				SignedBlocks:       []*SlashingProtectionProposal{{Slot: "200"}},
				SignedAttestations: []*SlashingProtectionAttestation{{SourceEpoch: "5", TargetEpoch: "6"}},
			},
			expected: &rules.SlashingProtection{
				HighestProposedSlot:        200,
				HighestAttestedSourceEpoch: 12,
				HighestAttestedTargetEpoch: 13,
			},
		},
		{
			name: "ExistingNewer",
			existing: &rules.SlashingProtection{
				HighestProposedSlot:        100,
				HighestAttestedSourceEpoch: 12,
				HighestAttestedTargetEpoch: 13,
			},
			imported: &SlashingProtectionData{
				PublicKey:          pubKeyHex,
				SignedBlocks:       []*SlashingProtectionProposal{{Slot: "50"}},
				SignedAttestations: []*SlashingProtectionAttestation{{SourceEpoch: "5", TargetEpoch: "6"}},
			},
			expected: &rules.SlashingProtection{
				HighestProposedSlot:        100,
				HighestAttestedSourceEpoch: 12,
				HighestAttestedTargetEpoch: 13,
			},
		},
	}

	for _, test := range tests {
		t.Run(test.name, func(t *testing.T) {
			storagePath := t.TempDir()
			viper.Reset()
			defer viper.Reset()
			viper.Set("storage-path", storagePath)
			viper.Set("genesis-validators-root", gvr)

			// Set up the existing slashing protection.
			ctx, cancel := context.WithCancel(context.Background())
			svc := openRules(ctx, t, storagePath)
			require.NoError(t, svc.ImportSlashingProtection(ctx, map[[48]byte]*rules.SlashingProtection{
				pubKey: test.existing,
			}))
			require.NoError(t, svc.Close(ctx))
			cancel()

			// Import the interchange data.
			ctx, cancel = context.WithCancel(context.Background())
			require.NoError(t, storeSlashingProtection(ctx, &SlashingProtection{
				Metadata: &SlashingProtectionMetadata{
					InterchangeFormatVersion: "5",
					GenesisValidatorsRoot:    gvr,
				},
				Data: []*SlashingProtectionData{test.imported},
			}))
			cancel()

			// Read back the result.
			ctx, cancel = context.WithCancel(context.Background())
			defer cancel()
			svc = openRules(ctx, t, storagePath)
			protection, err := svc.ExportSlashingProtection(ctx)
			require.NoError(t, err)
			require.NoError(t, svc.Close(ctx))
			require.Contains(t, protection, pubKey)
			require.Equal(t, test.expected.HighestProposedSlot, protection[pubKey].HighestProposedSlot)
			require.Equal(t, test.expected.HighestAttestedSourceEpoch, protection[pubKey].HighestAttestedSourceEpoch)
			require.Equal(t, test.expected.HighestAttestedTargetEpoch, protection[pubKey].HighestAttestedTargetEpoch)
		})
	}
}
