package jamf

// App patching through Jamf Pro (internal/apppatch, OFF by default).
//
// Ordinode never creates or edits Jamf policies. The admin creates, in
// Jamf Pro, one policy per app that installs it (any package / Patch
// Management / App Installer the admin trusts), scopes it to a static
// computer group, and gives Ordinode the policy and group IDs (Settings ›
// App patching › Jamf). "Patch through Jamf" then:
//
//  1. adds the Macs to that static group (Classic API computer_additions:
//     the group's other members are left alone), and
//  2. sends the Macs a blank push so they check in and run the policy
//     (its trigger must include Recurring Check-in).
//
// Only the server flag MDM_JAMF_DEPLOY and the admin's "Allow Ordinode to
// deploy through Jamf" setting together turn this on (apppatch checks both
// before calling; this file does not know about them). API role
// privileges: Update Static Computer Groups, Send Computer Remote Command
// to... "Send Blank Push" (Classic API computercommands).

import (
	"context"
	"encoding/xml"
	"fmt"
	"net/http"
	"regexp"
	"strconv"
	"strings"

	"github.com/sebastiansantos1986/ordinode/internal/core"
)

var jamfComputerIDRE = regexp.MustCompile(`^[0-9]{1,10}$`)

type classicGroupAdditions struct {
	XMLName   xml.Name `xml:"computer_group"`
	Additions struct {
		Computers []struct {
			ID string `xml:"id"`
		} `xml:"computer"`
	} `xml:"computer_additions"`
}

// TriggerPatchPolicy adds the Macs (Jamf computer IDs) to the static group
// the admin's patch policy is scoped to and sends them a blank push. It
// returns a short description for the job ("policy 12 via group 34").
func (c *Connector) TriggerPatchPolicy(ctx context.Context, policyID, groupID int, computerIDs []string) (string, error) {
	if policyID <= 0 || groupID <= 0 {
		return "", fmt.Errorf("%w: set the Jamf policy and static group for this app first", core.ErrInvalid)
	}
	if len(computerIDs) == 0 || len(computerIDs) > maxDeployComputers {
		return "", fmt.Errorf("%w: 1..%d Macs", core.ErrInvalid, maxDeployComputers)
	}
	var g classicGroupAdditions
	for _, id := range computerIDs {
		if !jamfComputerIDRE.MatchString(id) {
			return "", fmt.Errorf("%w: Jamf computer ID %q", core.ErrInvalid, id)
		}
		g.Additions.Computers = append(g.Additions.Computers, struct {
			ID string `xml:"id"`
		}{id})
	}
	body, err := xml.Marshal(g)
	if err != nil {
		return "", err
	}
	if _, err := c.classic(ctx, http.MethodPut, "/computergroups/id/"+strconv.Itoa(groupID), body); err != nil {
		return "", err
	}
	// Blank push in batches (the IDs go in the URL path).
	for start := 0; start < len(computerIDs); start += 100 {
		end := min(start+100, len(computerIDs))
		if _, err := c.classic(ctx, http.MethodPost, "/computercommands/command/BlankPush/id/"+strings.Join(computerIDs[start:end], ","), nil); err != nil {
			// The Macs are in the group: they run the policy at their next
			// check-in anyway. Report the push failure, not a deploy failure.
			return fmt.Sprintf("policy %d via group %d (blank push failed: Macs run it at their next check-in)", policyID, groupID), nil
		}
	}
	return fmt.Sprintf("policy %d via group %d", policyID, groupID), nil
}
