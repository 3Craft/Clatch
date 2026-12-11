//go:build !windows || (!amd64 && !arm64)

package winguard

import (
	"context"
	"errors"
)

var errUnsupported = errors.New("live Windows guard operations require Windows amd64 or arm64")

func Apply(context.Context, Config) (Report, error)  { return Report{}, errUnsupported }
func Verify(context.Context, Config) (Report, error) { return Report{}, errUnsupported }
func Remove(context.Context) (Report, error)         { return Report{}, errUnsupported }
