package store

import (
	"testing"

	"codeberg.org/qwc/tulli/internal/store/storetest"
)

var _ storetest.RefreshStore = (*Mem)(nil)

func TestMem_RefUpdatesContract(t *testing.T)        { storetest.RefUpdates(t, NewMem()) }
func TestMem_RefreshSchedulingContract(t *testing.T) { storetest.RefreshScheduling(t, NewMem()) }
