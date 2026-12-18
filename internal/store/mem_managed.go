package store

import "context"

// Managed objects (spec §5.10): kind → object key → the managing tool.

// ManagedBy returns who manages the object; "" when nobody does.
func (m *Mem) ManagedBy(_ context.Context, kind, key string) (string, error) {
	m.mu.Lock()
	defer m.mu.Unlock()
	return m.managed[kind][key], nil
}

// ManagedOfKind returns every managed object of a kind, by key.
func (m *Mem) ManagedOfKind(_ context.Context, kind string) (map[string]string, error) {
	m.mu.Lock()
	defer m.mu.Unlock()
	out := make(map[string]string, len(m.managed[kind]))
	for k, v := range m.managed[kind] {
		out[k] = v
	}
	return out, nil
}

// SetManagedBy marks the object as managed by by; "" releases it.
func (m *Mem) SetManagedBy(_ context.Context, kind, key, by string) error {
	m.mu.Lock()
	defer m.mu.Unlock()
	if by == "" {
		delete(m.managed[kind], key)
		return nil
	}
	if m.managed == nil {
		m.managed = map[string]map[string]string{}
	}
	if m.managed[kind] == nil {
		m.managed[kind] = map[string]string{}
	}
	m.managed[kind][key] = by
	return nil
}
