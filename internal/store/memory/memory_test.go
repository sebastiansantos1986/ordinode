package memory_test

import (
	"testing"

	"mdm/internal/core"
	"mdm/internal/store/memory"
	"mdm/internal/store/storetest"
)

func TestConformance(t *testing.T) {
	storetest.Run(t, func(t *testing.T) core.Store { return memory.New() })
}
