package audit

import "strings"

var (
	unscopedSecretProbes = []probe{{resource: "secrets", verbs: readVerbs, unnamed: true}}
	tokenProbes          = []probe{{resource: "serviceaccounts/token", verbs: []string{"create"}}}
)

func checkSecrets(grants []grant) (string, []item) {
	var abilities []string
	secrets := scan(grants, unscopedSecretProbes)
	if len(secrets) > 0 {
		abilities = append(abilities, "read Secrets without a name restriction")
	}
	tokens := scan(grants, tokenProbes)
	if len(tokens) > 0 {
		abilities = append(abilities, "mint ServiceAccount tokens")
	}
	items := itemsOf(grants, append(secrets, tokens...))
	if len(items) == 0 {
		return "", nil
	}
	return message("can "+strings.Join(abilities, " and "), items), items
}
