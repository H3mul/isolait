package cli

import (
	"encoding/json"
	"fmt"
	"strings"
	"text/tabwriter"

	"github.com/H3mul/isolait/internal/config"
	"github.com/H3mul/isolait/internal/daemon"
	"github.com/H3mul/isolait/internal/netd"
	"github.com/spf13/cobra"
)

// egressCmd is the `egress` group: the provider sets, a session's policy and its explanation. Without a subcommand it
// prints its help.
func egressCmd(d deps) *cobra.Command {
	cmd := &cobra.Command{
		Use:   "egress",
		Short: "Explain the network policy: providers, a session's status",
		Args:  cobra.NoArgs,
		RunE:  func(cmd *cobra.Command, _ []string) error { return cmd.Help() },
	}
	cmd.AddCommand(egressProvidersCmd(d), egressStatusCmd(d), egressLogCmd(d), egressSuggestCmd(d))
	return cmd
}

func egressProvidersCmd(d deps) *cobra.Command {
	return &cobra.Command{
		Use: "providers", Short: "List the endpoint sets: hosts, membership of the safe set and source", Args: cobra.NoArgs,
		RunE: func(cmd *cobra.Command, _ []string) error {
			p, err := d.paths()
			if err != nil {
				return err
			}
			cat, err := config.LoadCatalog(p)
			if err != nil {
				return err
			}
			tw := tabwriter.NewWriter(cmd.OutOrStdout(), 0, 4, 2, ' ', 0)
			fmt.Fprintln(tw, "PROVIDER\tSAFE\tSOURCE\tHOSTS\tDESCRIPTION")
			for _, n := range cat.Names() {
				pr, _ := cat.Lookup(n)
				hosts := make([]string, len(pr.Hosts))
				for i, h := range pr.Hosts {
					hosts[i] = h.Text
				}
				label := n
				if pr.Source == "extended" {
					label += " (extended)"
				}
				safe := "no"
				if pr.Safe {
					safe = "yes"
				}
				fmt.Fprintf(tw, "%s\t%s\t%s\t%s\t%s\n", label, safe, pr.Source, strings.Join(hosts, ", "), pr.Description)
			}
			return tw.Flush()
		},
	}
}

// egressStatusCmd prints a session's policy: the level and where it came from, the selected providers and their
// sources, the size of the tool set, the allowed and denied entries, the changes and the recent refusals.
func egressStatusCmd(d deps) *cobra.Command {
	return &cobra.Command{
		Use: "status [SID]", Short: "Show a session's policy: level, providers and why, allowed and denied entries, refusals",
		Args: cobra.MaximumNArgs(1),
		RunE: func(cmd *cobra.Command, args []string) error {
			base, id, err := target(cmd, d, args)
			if err != nil {
				return err
			}
			st, err := daemon.Query(base, id)
			if err != nil {
				return fmt.Errorf("session %s: %w", id, err)
			}
			w := cmd.OutOrStdout()
			e := st.Egress
			from := ""
			if e.LevelFrom != "" {
				from = " (from " + e.LevelFrom + ")"
			}
			fmt.Fprintf(w, "session    %s\nlevel      %s%s\n", st.ID, e.Level, from)
			if len(e.Providers) == 0 {
				fmt.Fprintln(w, "providers  none")
			}
			for _, p := range e.Providers {
				fmt.Fprintf(w, "provider   %s (from %s)\n", p.Name, strings.Join(p.From, "; "))
			}
			fmt.Fprintf(w, "tool set   %d host names (isolait egress providers lists the sets)\n", len(e.Names))
			for _, a := range e.Allow {
				fmt.Fprintf(w, "  allow    %s%s\n", a, privateMark(a))
			}
			for _, x := range e.Deny {
				fmt.Fprintf(w, "  deny     %s\n", x)
			}
			for _, c := range e.Changes {
				fmt.Fprintf(w, "  changed  %s\n", c)
			}
			refusalLines(w, st.Refusals)
			return nil
		},
	}
}

// egressLogCmd prints a session's refusals (the denial table) or, with --learn, its learn-mode recording.
func egressLogCmd(d deps) *cobra.Command {
	var asJSON, learn bool
	cmd := &cobra.Command{
		Use: "log [SID]", Short: "Show a session's refusals, or with --learn the recording of a learn-mode session", Args: cobra.MaximumNArgs(1),
		RunE: func(cmd *cobra.Command, args []string) error {
			base, id, err := target(cmd, d, args)
			if err != nil {
				return err
			}
			w := cmd.OutOrStdout()
			if learn {
				recs, err := daemon.LearnLog(base, id)
				if err != nil {
					return fmt.Errorf("session %s: %w (learn mode is started with --egress learn)", id, err)
				}
				if asJSON {
					return json.NewEncoder(w).Encode(recs)
				}
				tw := tabwriter.NewWriter(w, 0, 4, 2, ' ', 0)
				fmt.Fprintln(tw, "KIND\tWHAT\tNAME/ADDRESSES\tCOUNT\tBYTES OUT/IN\tTOOL\tSAFE")
				for _, r := range recs {
					where := r.Name
					if r.Kind == "dns" {
						where = strings.Join(r.Addrs, ",")
					}
					bytes := ""
					if r.Kind == "connect" {
						bytes = fmt.Sprintf("%d/%d", r.BytesOut, r.BytesIn)
					}
					fmt.Fprintf(tw, "%s\t%s\t%s\t%d\t%s\t%s\t%s\n", r.Kind, r.What, where, r.Count, bytes, r.Tool, r.Safe)
				}
				return tw.Flush()
			}
			st, err := daemon.Query(base, id)
			if err != nil {
				return fmt.Errorf("session %s: %w", id, err)
			}
			if asJSON {
				return json.NewEncoder(w).Encode(st.Refusals)
			}
			refusalLines(w, st.Refusals)
			return nil
		},
	}
	cmd.Flags().BoolVar(&asJSON, "json", false, "print JSON instead of the table")
	cmd.Flags().BoolVar(&learn, "learn", false, "print the learn-mode recording (the session must run with --egress learn)")
	return cmd
}

// egressSuggestCmd turns a learn-mode recording into the smallest policy that would have worked, ready to paste.
func egressSuggestCmd(d deps) *cobra.Command {
	var forLevel string
	cmd := &cobra.Command{
		Use: "suggest [SID]", Short: "Turn a learn-mode recording into the smallest policy that would have worked", Args: cobra.MaximumNArgs(1),
		RunE: func(cmd *cobra.Command, args []string) error {
			if forLevel != string(netd.LevelTool) && forLevel != string(netd.LevelSafe) {
				return fmt.Errorf("--for takes tool or safe, not %q", forLevel)
			}
			base, id, err := target(cmd, d, args)
			if err != nil {
				return err
			}
			recs, err := daemon.LearnLog(base, id)
			if err != nil {
				return fmt.Errorf("session %s: %w (learn mode is started with --egress learn)", id, err)
			}
			p, err := d.paths()
			if err != nil {
				return err
			}
			cat, err := config.LoadCatalog(p)
			if err != nil {
				return err
			}
			fmt.Fprint(cmd.OutOrStdout(), netd.Suggest(recs, cat, forLevel, id))
			return nil
		},
	}
	cmd.Flags().StringVar(&forLevel, "for", string(netd.LevelTool), "the level the policy is for: tool or safe")
	return cmd
}
