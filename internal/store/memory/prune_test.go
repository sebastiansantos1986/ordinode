package memory_test

import (
	"context"
	"fmt"
	"testing"
	"time"

	"github.com/sebastiansantos1986/ordinode/internal/core"
	"github.com/sebastiansantos1986/ordinode/internal/store/memory"
)

func TestPruneInventorySnapshots(t *testing.T) {
	ctx := context.Background()
	s := memory.New()
	now := time.Now().UTC()
	if err := s.CreateDevice(ctx, &core.Device{ID: "d1", Platform: core.PlatformMacOS, Status: core.DeviceStatusEnrolled, Identifier: "u1", CreatedAt: now, UpdatedAt: now}); err != nil {
		t.Fatal(err)
	}
	for i := 0; i < 15; i++ {
		src := core.InventorySourceAgent
		if i%5 == 0 {
			src = core.CommandDeviceInformation
		}
		if err := s.AddInventorySnapshot(ctx, &core.InventorySnapshot{ID: fmt.Sprintf("s%02d", i), DeviceID: "d1", Source: src,
			CollectedAt: now.Add(time.Duration(i) * time.Minute)}); err != nil {
			t.Fatal(err)
		}
	}
	n, err := s.PruneInventorySnapshots(ctx, "d1", core.InventorySourceAgent, 4)
	if err != nil || n != 8 {
		t.Fatalf("pruned %d, %v", n, err)
	}
	list, _ := s.ListInventorySnapshots(ctx, "d1", core.Page{Limit: 100})
	if len(list) != 7 || list[0].ID != "s14" {
		t.Fatalf("left = %d, newest %s", len(list), list[0].ID)
	}
	if err := s.DeleteInventorySnapshots(ctx, "d1", []string{"s14", "nope"}); err != nil {
		t.Fatal(err)
	}
	if list, _ := s.ListInventorySnapshots(ctx, "d1", core.Page{Limit: 100}); len(list) != 6 {
		t.Fatal(len(list))
	}
}
