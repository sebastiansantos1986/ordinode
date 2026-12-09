package intune

// App patching through Intune (internal/apppatch, OFF by default).
//
// Ordinode never creates or edits Intune apps. The admin uploads the app as
// a Win32 app in Intune and assigns it as Required to an Entra security
// group, and gives Ordinode that group (Settings › App patching › Intune).
// "Patch through Intune" then adds the PCs' Entra device objects to the
// group; Intune installs the app at the PCs' next sync.
//
// Only the server flag MDM_INTUNE_WRITE and the admin's "Allow Ordinode to
// deploy through Intune" setting together turn this on (apppatch checks
// both before calling). Graph application permissions:
// DeviceManagementManagedDevices.Read.All (already used for inventory),
// Device.Read.All and GroupMember.ReadWrite.All.

import (
	"context"
	"fmt"
	"net/http"
	"net/url"

	"github.com/sebastiansantos1986/ordinode/internal/connectors"
	"github.com/sebastiansantos1986/ordinode/internal/core"
)

const maxPatchPCs = 200

// AddPCsToPatchGroup adds the PCs (Intune managed device IDs) to the Entra
// group the app is assigned to. It returns a short description for the
// jobs and the IDs it could not add (not Entra-joined / registered).
func (c *Connector) AddPCsToPatchGroup(ctx context.Context, groupID string, managedDeviceIDs []string) (string, []string, error) {
	if !guidRE.MatchString(groupID) {
		return "", nil, fmt.Errorf("%w: set the Entra group for this app first", core.ErrInvalid)
	}
	if len(managedDeviceIDs) == 0 || len(managedDeviceIDs) > maxPatchPCs {
		return "", nil, fmt.Errorf("%w: 1..%d PCs at a time through Intune", core.ErrInvalid, maxPatchPCs)
	}
	var failed []string
	added := 0
	for _, id := range managedDeviceIDs {
		if !guidRE.MatchString(id) {
			return "", nil, fmt.Errorf("%w: Intune device ID %q", core.ErrInvalid, id)
		}
		var md struct {
			AzureADDeviceID string `json:"azureADDeviceId"`
		}
		if err := c.graph(ctx, c.cfg.GraphURL+"/deviceManagement/managedDevices/"+url.PathEscape(id)+"?$select=azureADDeviceId", nil, &md); err != nil {
			return "", nil, explainPatchGraph(err)
		}
		if !guidRE.MatchString(md.AzureADDeviceID) || md.AzureADDeviceID == "00000000-0000-0000-0000-000000000000" {
			failed = append(failed, id)
			continue
		}
		var dev struct {
			Value []struct {
				ID string `json:"id"`
			} `json:"value"`
		}
		q := url.Values{"$filter": {"deviceId eq " + odataString(md.AzureADDeviceID)}, "$select": {"id"}}
		if err := c.graph(ctx, c.cfg.GraphURL+"/devices?"+q.Encode(), nil, &dev); err != nil {
			return "", nil, explainPatchGraph(err)
		}
		if len(dev.Value) != 1 || !guidRE.MatchString(dev.Value[0].ID) {
			failed = append(failed, id)
			continue
		}
		ref := map[string]string{"@odata.id": c.cfg.GraphURL + "/directoryObjects/" + dev.Value[0].ID}
		err := c.send(ctx, http.MethodPost, c.cfg.GraphURL+"/groups/"+url.PathEscape(groupID)+"/members/$ref", ref, nil, true)
		// 400 "One or more added object references already exist" = already a member.
		if err != nil && connectors.StatusOf(err) != http.StatusBadRequest {
			return "", nil, explainPatchGraph(err)
		}
		added++
	}
	return fmt.Sprintf("Entra group %s (%d PCs added)", groupID, added), failed, nil
}

func explainPatchGraph(err error) error {
	if connectors.StatusOf(err) == http.StatusForbidden {
		return fmt.Errorf("%w: Intune refused the request: grant the Ordinode app Device.Read.All and GroupMember.ReadWrite.All (admin consent) in Entra ID", core.ErrConflict)
	}
	return err
}
