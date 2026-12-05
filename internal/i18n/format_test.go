package i18n

import "testing"

func TestValidateFormatAllowsPositionalReordering(t *testing.T) {
	source := "%s %d %f %t %v %%"
	translated := "%[5]v %[4]t %[3]f %[2]d %[1]s %%"
	if err := ValidateFormat(source, translated); err != nil {
		t.Fatalf("valid positional reordering rejected: %v", err)
	}
}

func TestValidateFormatChecksGoWidthAndPrecisionArguments(t *testing.T) {
	source := "%[3]*.[2]*[1]f"
	if err := ValidateFormat(source, source); err != nil {
		t.Fatalf("valid indexed width and precision rejected: %v", err)
	}
	if err := ValidateFormat(source, "%[2]*.[3]*[1]f"); err == nil {
		t.Fatal("changed width/precision argument positions were accepted")
	}
	if err := ValidateFormat("%*.*f", "%[1]*.[2]*[3]f"); err != nil {
		t.Fatalf("equivalent indexed width and precision rejected: %v", err)
	}
}

func TestValidateFormatRejectsLostChangedOrInvalidArguments(t *testing.T) {
	for _, pair := range [][2]string{
		{"%s expires in %d days", "%s expires"},
		{"%s", "%d"},
		{"%s", "%q"},
		{"value=100%%", "value=100%"},
		{"value %s", "value %2$s"},
	} {
		if err := ValidateFormat(pair[0], pair[1]); err == nil {
			t.Errorf("accepted %q => %q", pair[0], pair[1])
		}
	}
}

func TestAllBuiltInMessagesHaveValidFormatContracts(t *testing.T) {
	for _, key := range MessageKeys() {
		source := canonical.Messages[key].Source
		for _, language := range languages {
			if err := ValidateFormat(source, builtIn[language][key]); err != nil {
				t.Errorf("%s/%s: %v", language, key, err)
			}
		}
	}
}

func TestEmbeddedCatalogSchemaAndCoverage(t *testing.T) {
	if err := ValidateCatalog(); err != nil {
		t.Fatal(err)
	}
}
