package helpers

import (
	"reflect"
	"strings"

	"github.com/CycloneDX/cyclonedx-go"

	"github.com/anchore/syft/syft/file"
)

const executablePrefix = "syft:file:executable"

// EncodeExecutable encodes executable metadata as CycloneDX properties for its file component.
// It returns nil when there are none, so the component has no properties field.
func EncodeExecutable(executable file.Executable) *[]cyclonedx.Property {
	props := EncodeProperties(executable, executablePrefix)
	if len(props) == 0 {
		return nil
	}
	return &props
}

func decodeExecutable(properties *[]cyclonedx.Property) *file.Executable {
	if properties == nil {
		return nil
	}
	values := map[string]string{}
	for _, p := range *properties {
		if strings.HasPrefix(p.Name, executablePrefix+":") {
			values[p.Name] = p.Value
		}
	}
	if len(values) == 0 {
		return nil
	}
	executable, _ := Decode(reflect.TypeFor[*file.Executable](), values, executablePrefix, CycloneDXFields).(*file.Executable)
	return executable
}
