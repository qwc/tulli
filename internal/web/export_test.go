package web

// Routes is every pattern Handler registered (call Handler first).
func (s *Server) Routes() []string { return s.routes }

// OpenAPIJSON is the served API description.
func OpenAPIJSON() ([]byte, error) { return openAPIJSON() }
