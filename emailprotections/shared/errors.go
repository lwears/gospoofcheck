package shared

import "errors"

// ErrInvalidDomain indicates that the domain name is invalid
var ErrInvalidDomain = errors.New("invalid domain name")

// ErrInvalidResponse indicates that the response is invalid
var ErrInvalidResponse = errors.New("invalid response status code returned by the server")
