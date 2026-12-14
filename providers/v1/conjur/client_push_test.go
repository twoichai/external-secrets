/*
Copyright © The ESO Authors

Licensed under the Apache License, Version 2.0 (the "License");
you may not use this file except in compliance with the License.
You may obtain a copy of the License at

    https://www.apache.org/licenses/LICENSE-2.0

Unless required by applicable law or agreed to in writing, software
distributed under the License is distributed on an "AS IS" BASIS,
WITHOUT WARRANTIES OR CONDITIONS OF ANY KIND, either express or implied.
See the License for the specific language governing permissions and
limitations under the License.
*/

package conjur

import (
	"context"
	"errors"
	"fmt"
	"testing"

	"github.com/cyberark/conjur-api-go/conjurapi"
	"github.com/doodlesbykumbi/conjur-policy-go/pkg/conjurpolicy"
	"github.com/stretchr/testify/assert"
	"gopkg.in/yaml.v3"
	corev1 "k8s.io/api/core/v1"
	apiextensionsv1 "k8s.io/apiextensions-apiserver/pkg/apis/apiextensions/v1"
	clientfake "sigs.k8s.io/controller-runtime/pkg/client/fake"

	"github.com/external-secrets/external-secrets/providers/v1/conjur/fake"
	"github.com/external-secrets/external-secrets/runtime/esutils"
)

func TestDefaultPolicy(t *testing.T) {
	policy, err := conjurPolicy("secret1", []string{"foo", "bar", "baz"})
	assert.NoError(t, err)
	expected := `
- !policy
  id: secret1
  body:
    - !group
      id: delegation/consumers
      annotations:
        managed-by: "external-secrets"
        editable: "true"
    - !variable
      id: foo
      annotations:
        managed-by: "external-secrets"
    - !variable
      id: bar
      annotations:
        managed-by: "external-secrets"
    - !variable
      id: baz
      annotations:
        managed-by: "external-secrets"
    - !permit
      resource: !variable foo
      role: !group delegation/consumers
      privileges: [ read, execute ]
    - !permit
      resource: !variable bar
      role: !group delegation/consumers
      privileges: [ read, execute ]
    - !permit
      resource: !variable baz
      role: !group delegation/consumers
      privileges: [ read, execute ]`

	// roundtrip the expected output through a unmarshal/marshal to remove any formatting related issues
	p := conjurpolicy.PolicyStatements{}
	err = yaml.Unmarshal([]byte(expected), &p)
	assert.NoError(t, err)

	exp, err := yaml.Marshal(p)
	assert.NoError(t, err)

	assert.Equal(t, exp, policy)
}

type RemoteRef struct {
	RemoteKey string
	Property  string
	SecretKey string
}

func (r RemoteRef) GetRemoteKey() string {
	return r.RemoteKey
}

func (r RemoteRef) GetProperty() string {
	return r.Property
}

func (r RemoteRef) GetMetadata() *apiextensionsv1.JSON {
	return nil
}

func (r RemoteRef) GetSecretKey() string {
	return r.SecretKey
}

func TestPushSecret(t *testing.T) {
	tests := []struct {
		name           string
		secretValue    []byte
		remoteRef      RemoteRef
		expectedPolicy string
		expectedVar    string
		expectedVal    string
	}{
		{
			name:        "Push specified value to property",
			secretValue: []byte("password123"),
			remoteRef: RemoteRef{
				SecretKey: "password",
				RemoteKey: "data/vault/eso/db",
				Property:  "password",
			},
			expectedVar: "data/vault/eso/db/password",
			expectedVal: "password123",
			expectedPolicy: `- !policy
  id: db
  body:
    - !group
      id: delegation/consumers
      annotations:
        editable: "true"
        managed-by: external-secrets
    - !variable
      id: password
      annotations:
        managed-by: external-secrets
    - !permit
      role: !group delegation/consumers
      privileges: [read, execute]
      resource: !variable password
`,
		},
		{
			name:        "Push all values to a single property",
			secretValue: []byte("password123"),
			remoteRef: RemoteRef{
				RemoteKey: "data/vault/eso/db",
				Property:  "password",
			},
			expectedVar: "data/vault/eso/db/password",
			expectedVal: `{"password":"password123"}`,
		},
		{
			name:        "Push all values, unspecified property",
			secretValue: []byte("password123"),
			remoteRef: RemoteRef{
				RemoteKey: "data/vault/eso/db",
			},
			expectedVar: "data/vault/eso/db/password",
			expectedVal: "password123",
		},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			mockClient := &fake.ConjurMockClient{}
			// These cases exercise creation, not an already managed variable.
			mockClient.SecretDetailsErrors = map[string]error{tt.expectedVar: errors.New("not found")}
			provider := &Client{
				store: makeAPIKeySecretStore(svcURL, "conjur-hostid", "conjur-apikey", "myconjuraccount"),
				kube: clientfake.NewClientBuilder().
					WithObjects(makeFakeAPIKeySecrets()...).Build(),
				namespace: "default",
				client:    mockClient,
			}

			kubeSecret := &corev1.Secret{
				Data: map[string][]byte{
					"password": tt.secretValue,
				},
			}

			err := provider.PushSecret(context.Background(), kubeSecret, tt.remoteRef)

			if err != nil {
				t.Fatalf("PushSecret failed: %v", err)
			}

			if len(mockClient.AddSecretCalls) != 1 {
				t.Errorf("expected 1 AddSecret call, got %d", len(mockClient.AddSecretCalls))
			} else {
				call := mockClient.AddSecretCalls[0]
				if call.Variable != tt.expectedVar {
					t.Errorf("expected var %s, got %s", tt.expectedVar, call.Variable)
				}
				if call.Value != tt.expectedVal {
					t.Errorf("expected value %s, got %s", tt.expectedVal, call.Value)
				}
			}

			if tt.expectedPolicy != "" {
				if len(mockClient.LoadPolicyCalls) == 0 {
					t.Error("expected a LoadPolicy call but none occurred")
				} else {
					policy := mockClient.LoadPolicyCalls[0].Policy
					assert.Equal(t, tt.expectedPolicy, policy)
				}
			}
			assert.Len(t, mockClient.LoadPolicyCalls, 1, "missing variables must retain the policy creation path")
		})
	}
}

func TestPushExistingManagedSecretWithoutPolicyPermission(t *testing.T) {
	mock := &fake.ConjurMockClient{
		SecretDetails: map[string]*conjurapi.StaticSecretResponse{
			"data/cluster/rancher-registration-token": {
				Annotations: map[string]string{AnnotationManagedByKey: AnnotationManagedByValue},
			},
		},
		SecretValues:    map[string][]byte{"data/cluster/rancher-registration-token": []byte("old")},
		LoadPolicyError: errors.New("policy creation denied"),
	}
	provider := &Client{
		store:     makeAPIKeySecretStore(svcURL, "conjur-hostid", "conjur-apikey", "myconjuraccount"),
		kube:      clientfake.NewClientBuilder().WithObjects(makeFakeAPIKeySecrets()...).Build(),
		namespace: "default",
		client:    mock,
	}
	ref := RemoteRef{RemoteKey: "data/cluster", Property: "rancher-registration-token", SecretKey: "token"}
	secret := &corev1.Secret{Data: map[string][]byte{"token": []byte("new")}}
	err := provider.PushSecret(context.Background(), secret, ref)
	assert.NoError(t, err)
	assert.Empty(t, mock.LoadPolicyCalls, "updating an existing managed variable must not load policy")
	assert.Equal(t, []fake.AddSecretCall{{Variable: "data/cluster/rancher-registration-token", Value: "new"}}, mock.AddSecretCalls)

	// An unchanged source must not write another version.
	mock.SecretValues["data/cluster/rancher-registration-token"] = []byte("new")
	mock.AddSecretCalls = nil
	assert.NoError(t, provider.PushSecret(context.Background(), secret, ref))
	assert.Empty(t, mock.AddSecretCalls)
	assert.Empty(t, mock.LoadPolicyCalls)

	// Do not adopt a variable lacking the ownership annotation.
	mock.SecretDetails = map[string]*conjurapi.StaticSecretResponse{
		"data/cluster/rancher-registration-token": {},
	}
	mock.SecretValues["data/cluster/rancher-registration-token"] = []byte("old")
	assert.NoError(t, provider.PushSecret(context.Background(), secret, ref))
	assert.Empty(t, mock.AddSecretCalls)
	assert.Empty(t, mock.LoadPolicyCalls)
}

func TestPushMixedExistingAndMissingVariables(t *testing.T) {
	for _, denyPolicy := range []bool{false, true} {
		t.Run(fmt.Sprintf("denyPolicy=%t", denyPolicy), func(t *testing.T) {
			mock := &fake.ConjurMockClient{
				SecretDetailsErrors: map[string]error{"data/cluster/missing": errors.New("not found")},
				SecretValues:        map[string][]byte{"data/cluster/existing": []byte("old")},
			}
			if denyPolicy {
				mock.LoadPolicyError = errors.New("policy creation denied")
			}
			provider := &Client{
				store:     makeAPIKeySecretStore(svcURL, "conjur-hostid", "conjur-apikey", "myconjuraccount"),
				kube:      clientfake.NewClientBuilder().WithObjects(makeFakeAPIKeySecrets()...).Build(),
				namespace: "default",
				client:    mock,
			}
			err := provider.PushSecret(context.Background(), &corev1.Secret{Data: map[string][]byte{
				"existing": []byte("new-existing"), "missing": []byte("new-missing"),
			}}, RemoteRef{RemoteKey: "data/cluster"})
			if denyPolicy {
				assert.ErrorContains(t, err, "policy creation denied")
				assert.Empty(t, mock.AddSecretCalls, "policy failure must occur before value writes")
			} else {
				assert.NoError(t, err)
				assert.ElementsMatch(t, []fake.AddSecretCall{
					{Variable: "data/cluster/existing", Value: "new-existing"},
					{Variable: "data/cluster/missing", Value: "new-missing"},
				}, mock.AddSecretCalls)
			}
			if assert.Len(t, mock.LoadPolicyCalls, 1) {
				assert.Equal(t, "data", mock.LoadPolicyCalls[0].PolicyID)
				assert.Contains(t, mock.LoadPolicyCalls[0].Policy, "id: missing")
				assert.NotContains(t, mock.LoadPolicyCalls[0].Policy, "id: existing")
			}
		})
	}
}

func TestCheckSecretsSeparatesCreationFromUpdates(t *testing.T) {
	mock := &fake.ConjurMockClient{
		SecretDetailsErrors: map[string]error{"data/cluster/missing": errors.New("not found")},
		SecretValues:        map[string][]byte{"data/cluster/existing": []byte("old")},
	}
	updates, creates, err := checkSecrets(mock, "data/cluster", []string{"existing", "missing"}, map[string]string{"existing": "new", "missing": "new"}, "", "")
	assert.NoError(t, err)
	assert.Equal(t, []string{"existing", "missing"}, updates)
	assert.Equal(t, []string{"missing"}, creates)
}

func TestCheckSecrets(t *testing.T) {
	tests := []struct {
		name             string
		conjurSecretName string
		conjurVars       []string
		secretData       map[string]string
		property         string
		key              string
		setupMock        func(m *fake.ConjurMockClient)
		expectedUpdates  []string
	}{
		{
			name:             "Unmanaged secret (should skip despite drift)",
			conjurSecretName: "db",
			conjurVars:       []string{"pass"},
			secretData:       map[string]string{"pass": "new-value"},
			setupMock: func(m *fake.ConjurMockClient) {
				m.SecretDetails = map[string]*conjurapi.StaticSecretResponse{
					"db/pass": {
						StaticSecret: conjurapi.StaticSecret{
							Annotations: map[string]string{"owner": "manual"},
						},
					},
				}
				m.SecretValues = map[string][]byte{"db/pass": []byte("old-value")}
			},
			expectedUpdates: []string{},
		},
		{
			name:             "Managed secret with drift (should update)",
			conjurSecretName: "db",
			conjurVars:       []string{"pass"},
			secretData:       map[string]string{"pass": "new-value"},
			setupMock: func(m *fake.ConjurMockClient) {
				m.SecretValues = map[string][]byte{"db/pass": []byte("old-value")}
			},
			expectedUpdates: []string{"pass"},
		},
		{
			name:             "Managed secret, no drift (should skip)",
			conjurSecretName: "db",
			conjurVars:       []string{"pass"},
			secretData:       map[string]string{"pass": "same-value"},
			setupMock: func(m *fake.ConjurMockClient) {
				m.SecretValues = map[string][]byte{"db/pass": []byte("same-value")}
			},
			expectedUpdates: []string{},
		},
		{
			name:             "Property + Key: Value differs (should update)",
			conjurSecretName: "api",
			conjurVars:       []string{"token"},
			property:         "credential",
			key:              "apikey",
			secretData:       map[string]string{"apikey": "new-val"},
			setupMock: func(m *fake.ConjurMockClient) {
				m.SecretValues = map[string][]byte{"api/token": []byte("old-val")}
			},
			expectedUpdates: []string{"token"},
		},
		{
			name:             "Property + Key: Value matches (should skip)",
			conjurSecretName: "api",
			conjurVars:       []string{"token"},
			property:         "credential",
			key:              "apikey",
			secretData:       map[string]string{"apikey": "same-val"},
			setupMock: func(m *fake.ConjurMockClient) {
				m.SecretValues = map[string][]byte{"api/token": []byte("same-val")}
			},
			expectedUpdates: []string{},
		},
		{
			name:             "Property only (JSON): Matches marshaled data (should skip)",
			conjurSecretName: "app",
			conjurVars:       []string{"config"},
			property:         "json-blob",
			key:              "",
			secretData:       map[string]string{"user": "admin", "port": "8080"},
			setupMock: func(m *fake.ConjurMockClient) {
				marshaled, _ := esutils.JSONMarshal(map[string]string{"user": "admin", "port": "8080"})
				m.SecretValues = map[string][]byte{"app/config": marshaled}
			},
			expectedUpdates: []string{},
		},
		{
			name:             "Property only (JSON): Data differs (should update)",
			conjurSecretName: "app",
			conjurVars:       []string{"config"},
			property:         "json-blob",
			key:              "",
			secretData:       map[string]string{"user": "admin"},
			setupMock: func(m *fake.ConjurMockClient) {
				m.SecretValues = map[string][]byte{"app/config": []byte(`{"user":"old"}`)}
			},
			expectedUpdates: []string{"config"},
		},
		{
			name:             "Key-only (Flat): Value matches (should skip)",
			conjurSecretName: "db",
			conjurVars:       []string{"username"},
			property:         "",
			secretData:       map[string]string{"username": "admin"},
			setupMock: func(m *fake.ConjurMockClient) {
				m.SecretValues = map[string][]byte{"db/username": []byte("admin")}
			},
			expectedUpdates: []string{},
		},
		{
			name:             "Key-only (Flat): Value differs (should update)",
			conjurSecretName: "db",
			conjurVars:       []string{"username"},
			property:         "",
			secretData:       map[string]string{"username": "new-admin"},
			setupMock: func(m *fake.ConjurMockClient) {
				m.SecretValues = map[string][]byte{"db/username": []byte("old-admin")}
			},
			expectedUpdates: []string{"username"},
		},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			mock := &fake.ConjurMockClient{
				SecretDetails: make(map[string]*conjurapi.StaticSecretResponse),
				SecretValues:  make(map[string][]byte),
			}
			tt.setupMock(mock)

			updates, _, err := checkSecrets(mock, tt.conjurSecretName, tt.conjurVars, tt.secretData, tt.property, tt.key)

			assert.NoError(t, err)

			assert.Equal(t, tt.expectedUpdates, updates)
		})
	}
}
