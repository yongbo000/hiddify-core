package hcommon

import "encoding/json"

type AppSettings struct {
	Id    string
	Value any
}

// appSettingsJSON is the on-disk envelope for AppSettings. AppSettings.Value is
// an untyped field, so plain JSON would silently turn []byte blobs (certificate
// and key material) into base64 strings and ints into float64. Bytes get their
// own field to round-trip losslessly, and are base64 encoded by encoding/json.
type appSettingsJSON struct {
	Id         string          `json:"id"`
	Value      json.RawMessage `json:"value,omitempty"`
	ValueBytes []byte          `json:"value_bytes,omitempty"`
}

func (s AppSettings) MarshalJSON() ([]byte, error) {
	envelope := appSettingsJSON{Id: s.Id}
	if raw, ok := s.Value.([]byte); ok {
		envelope.ValueBytes = raw
		return json.Marshal(envelope)
	}
	if s.Value != nil {
		encoded, err := json.Marshal(s.Value)
		if err != nil {
			return nil, err
		}
		envelope.Value = encoded
	}
	return json.Marshal(envelope)
}

func (s *AppSettings) UnmarshalJSON(data []byte) error {
	var envelope appSettingsJSON
	if err := json.Unmarshal(data, &envelope); err != nil {
		// Tolerate the pre-envelope shape: {"Id": "...", "Value": ...}.
		var legacy struct {
			Id    string `json:"Id"`
			Value any    `json:"Value"`
		}
		if legacyErr := json.Unmarshal(data, &legacy); legacyErr != nil {
			return err
		}
		s.Id = legacy.Id
		s.Value = legacy.Value
		return nil
	}
	s.Id = envelope.Id
	if envelope.ValueBytes != nil {
		s.Value = envelope.ValueBytes
		return nil
	}
	if len(envelope.Value) == 0 {
		s.Value = nil
		return nil
	}
	var value any
	if err := json.Unmarshal(envelope.Value, &value); err != nil {
		return err
	}
	s.Value = value
	return nil
}
