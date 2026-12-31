package utils

import "golang.org/x/sys/windows/registry"

const upstreamPipeValueName = "UpstreamPipe"

func LoadUpstreamPipeFromRegistry() string {
	key, err := registry.OpenKey(registry.CURRENT_USER, confirmRegPath, registry.QUERY_VALUE)
	if err != nil {
		return ""
	}
	defer key.Close()
	path, _, err := key.GetStringValue(upstreamPipeValueName)
	if err != nil {
		return ""
	}
	return path
}

func SaveUpstreamPipeToRegistry(path string) error {
	key, _, err := registry.CreateKey(registry.CURRENT_USER, confirmRegPath, registry.SET_VALUE)
	if err != nil {
		return err
	}
	defer key.Close()
	return key.SetStringValue(upstreamPipeValueName, path)
}
