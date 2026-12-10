// Command demo-data writes Ordinode's synthetic demo data: the fictional
// company Acme (acme.example) as the three file sources the server reads
// when MDM_DEMO_DATA_DIR is set (jamf.json, intune.json, crowdstrike.json,
// plus demo-meta.json). No real data is read or used. docs/DEMO-DATA.md.
//
//	demo-data -out /srv/ordinode-demo-data -seed 42            # day 0 (start = today, UTC)
//	demo-data -out /srv/ordinode-demo-data -advance            # next day of the same fleet
//	demo-data -out /srv/ordinode-demo-data -today              # the day matching today's date (cron)
//	demo-data -out DIR -seed 42 -start 2026-12-01 -day 30      # any day, reproducibly
//
// The files depend only on (seed, start, devices, day): reruns give
// byte-identical files.
package main

import (
	"encoding/json"
	"errors"
	"flag"
	"fmt"
	"io"
	"os"
	"time"

	"github.com/sebastiansantos1986/ordinode/internal/demodata"
)

func main() {
	if err := run(os.Args[1:], os.Stdout, time.Now); err != nil {
		fmt.Fprintln(os.Stderr, "demo-data:", err)
		os.Exit(1)
	}
}

func run(args []string, stdout io.Writer, now func() time.Time) error {
	fs := flag.NewFlagSet("demo-data", flag.ContinueOnError)
	fs.SetOutput(stdout)
	out := fs.String("out", "", "directory to write jamf.json, intune.json, crowdstrike.json and demo-meta.json (required)")
	seed := fs.Uint64("seed", 1, "random seed (same seed, start and day: same files)")
	devices := fs.Int("devices", 300, "initial number of devices (10..20000)")
	start := fs.String("start", "", "day 0 as YYYY-MM-DD (default: from demo-meta.json, else today UTC)")
	day := fs.Int("day", -1, "day to generate (0 = initial fleet)")
	advance := fs.Bool("advance", false, "generate the day after the one in demo-meta.json")
	today := fs.Bool("today", false, "generate the day matching today's UTC date (days since start); safe to rerun")
	quiet := fs.Bool("q", false, "do not print the summary")
	if err := fs.Parse(args); err != nil {
		return err
	}
	if fs.NArg() > 0 {
		return fmt.Errorf("unexpected arguments: %v", fs.Args())
	}
	if *out == "" {
		return errors.New("-out is required")
	}
	set := map[string]bool{}
	fs.Visit(func(f *flag.Flag) { set[f.Name] = true })
	modes := 0
	for _, m := range []string{"day", "advance", "today"} {
		if set[m] {
			modes++
		}
	}
	if modes > 1 {
		return errors.New("use only one of -day, -advance and -today")
	}

	meta, err := demodata.ReadMeta(*out)
	if err != nil {
		return err
	}
	opts := demodata.Options{Seed: *seed, Devices: *devices}
	if meta != nil && (*advance || *today) {
		// Continue the fleet in the directory; explicit flags must agree.
		if set["seed"] && *seed != meta.Seed {
			return fmt.Errorf("-seed %d differs from %d in %s (use -day to start over)", *seed, meta.Seed, demodata.MetaFile)
		}
		if set["devices"] && *devices != meta.Devices {
			return fmt.Errorf("-devices %d differs from %d in %s", *devices, meta.Devices, demodata.MetaFile)
		}
		if set["start"] && *start != meta.Start {
			return fmt.Errorf("-start %s differs from %s in %s", *start, meta.Start, demodata.MetaFile)
		}
		opts.Seed, opts.Devices = meta.Seed, meta.Devices
		*start = meta.Start
	}
	if *advance && meta == nil {
		return fmt.Errorf("-advance needs %s in %s (generate day 0 first)", demodata.MetaFile, *out)
	}
	if *start == "" {
		if meta != nil && !set["seed"] {
			*start = meta.Start
		} else {
			*start = now().UTC().Format("2006-01-02")
		}
	}
	st, err := time.Parse("2006-01-02", *start)
	if err != nil {
		return fmt.Errorf("-start %q: want YYYY-MM-DD", *start)
	}
	opts.Start = st
	switch {
	case *advance:
		opts.Day = meta.Day + 1
	case *today:
		opts.Day = int(now().UTC().Sub(st).Hours() / 24)
		if opts.Day < 0 {
			opts.Day = 0
		}
	case set["day"]:
		if *day < 0 {
			return errors.New("-day must be >= 0")
		}
		opts.Day = *day
	}

	res, err := demodata.Generate(opts)
	if err != nil {
		return err
	}
	if err := demodata.WriteDir(*out, res); err != nil {
		return err
	}
	if !*quiet {
		b, _ := json.MarshalIndent(res.Meta, "", "  ")
		fmt.Fprintf(stdout, "wrote %s/{%s,%s,%s,%s}\n%s\n", *out, demodata.JamfFile, demodata.IntuneFile, demodata.CrowdStrikeFile, demodata.MetaFile, b)
	}
	return nil
}
