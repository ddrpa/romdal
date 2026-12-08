package sdk

import (
	"bytes"
	"context"
	"encoding/json"
	"fmt"
	"io"
	"os"
	"reflect"
	"sort"
	"strconv"
	"strings"

	"romdal/pkg/protocol"
)

// Error represents a structured error with a machine-readable protocol error code.
type Error struct {
	Code    string
	Message string
}

func (e *Error) Error() string {
	if e.Code == "" {
		return e.Message
	}
	return fmt.Sprintf("%s: %s", e.Code, e.Message)
}

// NewError constructs a structured sdk.Error.
func NewError(code, msg string) *Error {
	return &Error{Code: code, Message: msg}
}

// BridgeCaller invokes romdal-helper over the zero-trust IPC channel.
type BridgeCaller interface {
	Call(ctx context.Context, req protocol.IPCRequest) (*protocol.IPCResponse, error)
}

// TaskContext carries runtime context for executing a task handler.
type TaskContext struct {
	TaskID string
	Bridge BridgeCaller
}

// HandlerFunc executes a task given raw remote JSON parameters and returns optional output data.
type HandlerFunc func(ctx context.Context, tctx TaskContext, remoteParams json.RawMessage) (any, error)

// CallHelper dispatches an action to romdal-helper over the zero-trust IPC bridge and decodes its output.
func CallHelper(ctx context.Context, tctx TaskContext, action string, remoteParams json.RawMessage) (any, error) {
	if tctx.Bridge == nil {
		return nil, NewError(protocol.ErrInternal, "helper bridge not configured")
	}
	reqID := fmt.Sprintf("req-%s-%s", tctx.TaskID, action)
	resp, err := tctx.Bridge.Call(ctx, protocol.IPCRequest{
		RequestID:    reqID,
		TaskID:       tctx.TaskID,
		Action:       action,
		RemoteParams: remoteParams,
	})
	if err != nil {
		return nil, NewError(protocol.ErrIPCFailed, err.Error())
	}
	if !resp.OK {
		code := resp.ErrorCode
		if code == "" {
			code = protocol.ErrInternal
		}
		return nil, NewError(code, resp.ErrorMessage)
	}
	var out any
	if len(resp.Data) > 0 {
		_ = json.Unmarshal(resp.Data, &out)
	}
	return out, nil
}

// Module describes a pluggable romdal-agent module.
type Module interface {
	Name() string
	Actions() map[string]HandlerFunc
}

// Registry stores registered handlers filtered by enabled_actions.
type Registry struct {
	enabled  map[string]struct{}
	handlers map[string]HandlerFunc
}

// NewRegistry creates a Registry allowing only the specified business action names.
// Modules registered with force=true (e.g. built-in sys.*) bypass the allowlist.
func NewRegistry(enabledActions []string) *Registry {
	enabled := make(map[string]struct{}, len(enabledActions))
	for _, a := range enabledActions {
		a = strings.TrimSpace(a)
		if a != "" {
			enabled[a] = struct{}{}
		}
	}
	return &Registry{
		enabled:  enabled,
		handlers: make(map[string]HandlerFunc),
	}
}

// RegisterModule registers a module's actions that are present in enabled_actions
// (or all of its actions if force=true).
func (r *Registry) RegisterModule(m Module, force bool) error {
	for action, h := range m.Actions() {
		if !force {
			if _, ok := r.enabled[action]; !ok {
				continue
			}
		}
		if _, exists := r.handlers[action]; exists {
			return fmt.Errorf("duplicate handler for action %q", action)
		}
		r.handlers[action] = h
	}
	return nil
}

// Lookup returns the handler for the given action.
func (r *Registry) Lookup(action string) (HandlerFunc, bool) {
	h, ok := r.handlers[action]
	return h, ok
}

// RegisteredBusinessActions returns a sorted, non-nil slice of all registered non-sys.* actions.
func (r *Registry) RegisteredBusinessActions() []string {
	out := make([]string, 0, len(r.handlers))
	for action := range r.handlers {
		if protocol.IsSysAction(action) {
			continue
		}
		out = append(out, action)
	}
	sort.Strings(out)
	return out
}

// TypedHandler wraps a strongly-typed remote parameter handler with strict orthogonal validation.
func TypedHandler[P any](fn func(ctx context.Context, tctx TaskContext, params *P) (any, error)) HandlerFunc {
	return func(ctx context.Context, tctx TaskContext, remoteParams json.RawMessage) (any, error) {
		p, _, err := parseRemote[P](remoteParams)
		if err != nil {
			return nil, err
		}
		return fn(ctx, tctx, p)
	}
}

// ValidateRemoteParams validates raw JSON against struct P's orthogonal source tags without loading local policy.
// It rejects any control-plane attempt to inject source:"local" fields with ERR_ILLEGAL_REMOTE_PARAM.
func ValidateRemoteParams[P any](rawJSON []byte) (string, error) {
	_, lookupKey, err := parseRemote[P](rawJSON)
	return lookupKey, err
}

// ParseRemoteParams strictly parses remote_params JSON into struct P using orthogonal source tags.
func ParseRemoteParams[P any](rawJSON []byte) (*P, error) {
	p, _, err := parseRemote[P](rawJSON)
	return p, err
}

// Assemble performs zero-trust orthogonal parameter assembly for romdal-helper:
// 1. Strictly parses remote JSON (rejecting any source:"local" fields or unknown fields).
// 2. Extracts the role:"lookup_key" value.
// 3. Queries local policyLookup(lookupKey) and populates ONLY source:"local" fields.
// 4. Validates required local fields.
func Assemble[P any](rawJSON []byte, policyLookup func(key string) (map[string]any, error)) (*P, string, error) {
	p, lookupKey, err := parseRemote[P](rawJSON)
	if err != nil {
		return nil, "", err
	}
	if lookupKey == "" {
		return nil, "", NewError(protocol.ErrInvalidRequest, "missing lookup_key in remote_params")
	}
	if policyLookup == nil {
		return nil, "", NewError(protocol.ErrInternal, "policy lookup function is nil")
	}

	policyMap, err := policyLookup(lookupKey)
	if err != nil {
		return nil, "", err
	}
	if policyMap == nil {
		return nil, "", NewError(protocol.ErrPolicyNotFound, fmt.Sprintf("policy not found for key %q", lookupKey))
	}

	v := reflect.ValueOf(p).Elem()
	t := v.Type()
	for i := 0; i < t.NumField(); i++ {
		f := t.Field(i)
		if f.Tag.Get("source") != "local" {
			continue
		}
		jsonName := fieldJSONName(f)
		if jsonName == "" || jsonName == "-" {
			continue
		}
		rawVal, exists := policyMap[jsonName]
		if !exists || rawVal == nil {
			if f.Tag.Get("required") == "true" {
				return nil, "", NewError(protocol.ErrPolicyNotFound, fmt.Sprintf("local policy missing required field %q for key %q", jsonName, lookupKey))
			}
			continue
		}
		if err := assignValue(v.Field(i), rawVal, jsonName); err != nil {
			return nil, "", NewError(protocol.ErrInternal, err.Error())
		}
		if f.Tag.Get("required") == "true" && isZeroValue(v.Field(i)) {
			return nil, "", NewError(protocol.ErrPolicyNotFound, fmt.Sprintf("local policy field %q must not be empty for key %q", jsonName, lookupKey))
		}
	}

	return p, lookupKey, nil
}

func parseRemote[P any](rawJSON []byte) (*P, string, error) {
	var p P
	v := reflect.ValueOf(&p).Elem()
	t := v.Type()
	if t.Kind() != reflect.Struct {
		return nil, "", NewError(protocol.ErrInternal, "parameter type must be a struct")
	}

	// Build field metadata maps.
	type fieldMeta struct {
		index    int
		field    reflect.StructField
		source   string
		required bool
		isLookup bool
	}
	remoteFields := make(map[string]fieldMeta)
	localFields := make(map[string]struct{})
	for i := 0; i < t.NumField(); i++ {
		f := t.Field(i)
		jsonName := fieldJSONName(f)
		if jsonName == "" || jsonName == "-" {
			continue
		}
		src := f.Tag.Get("source")
		switch src {
		case "remote":
			remoteFields[jsonName] = fieldMeta{
				index:    i,
				field:    f,
				source:   src,
				required: f.Tag.Get("required") == "true",
				isLookup: f.Tag.Get("role") == "lookup_key",
			}
		case "local":
			localFields[jsonName] = struct{}{}
		default:
			return nil, "", NewError(protocol.ErrInternal, fmt.Sprintf("struct field %s missing orthogonal source tag", f.Name))
		}
	}

	if len(bytes.TrimSpace(rawJSON)) == 0 {
		rawJSON = []byte("{}")
	}

	// Decode strictly into map[string]json.RawMessage and verify no trailing tokens.
	dec := json.NewDecoder(bytes.NewReader(rawJSON))
	dec.UseNumber()
	var rawMap map[string]json.RawMessage
	if err := dec.Decode(&rawMap); err != nil {
		return nil, "", NewError(protocol.ErrInvalidRequest, fmt.Sprintf("invalid remote_params json: %v", err))
	}
	if err := ensureEOF(dec); err != nil {
		return nil, "", NewError(protocol.ErrInvalidRequest, err.Error())
	}

	// Check every incoming key against local and remote field sets.
	for k := range rawMap {
		if _, isLocal := localFields[k]; isLocal {
			return nil, "", NewError(protocol.ErrIllegalRemoteParam, fmt.Sprintf("remote_params must not supply local-only field %q", k))
		}
		if _, isRemote := remoteFields[k]; !isRemote {
			return nil, "", NewError(protocol.ErrInvalidRequest, fmt.Sprintf("unknown remote_params field %q", k))
		}
	}

	var lookupKey string
	for name, meta := range remoteFields {
		rawVal, present := rawMap[name]
		if !present || bytes.Equal(bytes.TrimSpace(rawVal), []byte("null")) {
			if meta.required {
				return nil, "", NewError(protocol.ErrInvalidRequest, fmt.Sprintf("missing required remote_params field %q", name))
			}
			continue
		}
		fv := v.Field(meta.index)
		ptr := reflect.New(fv.Type())
		subDec := json.NewDecoder(bytes.NewReader(rawVal))
		subDec.DisallowUnknownFields()
		if err := subDec.Decode(ptr.Interface()); err != nil {
			return nil, "", NewError(protocol.ErrInvalidRequest, fmt.Sprintf("invalid field %q: %v", name, err))
		}
		fv.Set(ptr.Elem())
		if meta.required && isZeroValue(fv) {
			return nil, "", NewError(protocol.ErrInvalidRequest, fmt.Sprintf("required remote_params field %q must not be empty", name))
		}
		if meta.isLookup {
			lookupKey = fv.String()
		}
	}

	return &p, lookupKey, nil
}

func ensureEOF(dec *json.Decoder) error {
	var extra any
	err := dec.Decode(&extra)
	if err == io.EOF {
		return nil
	}
	if err != nil {
		return fmt.Errorf("trailing json data: %w", err)
	}
	return fmt.Errorf("unexpected trailing json token")
}

func fieldJSONName(f reflect.StructField) string {
	tag := f.Tag.Get("json")
	if tag == "" {
		return f.Name
	}
	parts := strings.Split(tag, ",")
	return parts[0]
}

func isZeroValue(v reflect.Value) bool {
	if v.Kind() == reflect.String {
		return strings.TrimSpace(v.String()) == ""
	}
	if v.Kind() == reflect.Slice {
		return v.Len() == 0
	}
	return v.IsZero()
}

func assignValue(dst reflect.Value, val any, fieldName string) error {
	switch dst.Kind() {
	case reflect.String:
		s, ok := val.(string)
		if !ok {
			return fmt.Errorf("local field %q expects string, got %T", fieldName, val)
		}
		dst.SetString(s)
		return nil
	case reflect.Uint32:
		if dst.Type() == reflect.TypeOf(os.FileMode(0)) {
			mode, err := parseFileMode(val)
			if err != nil {
				return fmt.Errorf("local field %q: %w", fieldName, err)
			}
			dst.SetUint(uint64(mode))
			return nil
		}
		n, err := toUint64(val)
		if err != nil {
			return fmt.Errorf("local field %q: %w", fieldName, err)
		}
		dst.SetUint(n)
		return nil
	case reflect.Int, reflect.Int64:
		n, err := toInt64(val)
		if err != nil {
			return fmt.Errorf("local field %q: %w", fieldName, err)
		}
		dst.SetInt(n)
		return nil
	case reflect.Bool:
		b, ok := val.(bool)
		if !ok {
			return fmt.Errorf("local field %q expects bool, got %T", fieldName, val)
		}
		dst.SetBool(b)
		return nil
	case reflect.Slice:
		if dst.Type().Elem().Kind() != reflect.String {
			return fmt.Errorf("unsupported local slice element type %s for %q", dst.Type().Elem().Kind(), fieldName)
		}
		switch s := val.(type) {
		case []string:
			dst.Set(reflect.ValueOf(append([]string(nil), s...)))
			return nil
		case []any:
			out := make([]string, len(s))
			for idx, item := range s {
				str, ok := item.(string)
				if !ok {
					return fmt.Errorf("local field %q[%d] expects string, got %T", fieldName, idx, item)
				}
				out[idx] = str
			}
			dst.Set(reflect.ValueOf(out))
			return nil
		default:
			return fmt.Errorf("local field %q expects []string, got %T", fieldName, val)
		}
	default:
		return fmt.Errorf("unsupported local field type %s for %q", dst.Kind(), fieldName)
	}
}

func parseFileMode(val any) (os.FileMode, error) {
	switch v := val.(type) {
	case string:
		u, err := strconv.ParseUint(strings.TrimSpace(v), 8, 32)
		if err != nil {
			return 0, fmt.Errorf("invalid octal file_mode %q: %w", v, err)
		}
		return os.FileMode(u), nil
	case int:
		return os.FileMode(v), nil
	case int64:
		return os.FileMode(v), nil
	case uint32:
		return os.FileMode(v), nil
	case float64:
		return os.FileMode(uint32(v)), nil
	default:
		return 0, fmt.Errorf("unsupported file_mode type %T", val)
	}
}

func toUint64(val any) (uint64, error) {
	switch v := val.(type) {
	case int:
		return uint64(v), nil
	case int64:
		return uint64(v), nil
	case uint64:
		return v, nil
	case float64:
		return uint64(v), nil
	default:
		return 0, fmt.Errorf("expected integer, got %T", val)
	}
}

func toInt64(val any) (int64, error) {
	switch v := val.(type) {
	case int:
		return int64(v), nil
	case int64:
		return v, nil
	case float64:
		return int64(v), nil
	default:
		return 0, fmt.Errorf("expected integer, got %T", val)
	}
}
