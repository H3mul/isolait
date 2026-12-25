package sandbox

import "github.com/H3mul/isolait/internal/plan"

// AddWorkspace records a broker-mounted workspace and the layers on it (the .isolait mask and the guarded files, with
// Dst relative to the workspace) in the plan, so the mountinfo checks know about them. The mounts themselves are made
// by mounts.MountWorkspace.
func AddWorkspace(p *plan.Plan, name, src string, ro bool, layers []plan.Entry) (dst string, err error) {
	dst = Workspaces + "/" + name
	if err := p.Add(plan.Entry{Kind: plan.Workspace, Src: src, Dst: dst, RO: ro}); err != nil {
		return "", err
	}
	for _, l := range layers {
		l.Dst = dst + "/" + l.Dst
		if err := p.Add(l); err != nil {
			return "", err
		}
	}
	return dst, nil
}
