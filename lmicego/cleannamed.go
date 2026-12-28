// lmice clean's named removals: what can be data, so clean never takes it
// by itself, goes only when a person names it. --docker-volume NAME removes
// a Docker volume attached to no container (docker volume rm: its data is
// gone); --vm-image PATH moves a VM disk image into lmice's retired folder,
// where clean takes it 30 days later, or with --delete removes it at once.
// Each must be one lmice space lists (an unattached volume, a VM disk no
// running program holds), and the device re-checks it right before.
package main

import (
	"fmt"
	"io"
	"linuxmice/lmicego/internal/cli"
	"strings"
)

// namedArgs takes --docker-volume NAME, --vm-image PATH (each repeatable)
// and --delete out of clean's words, and returns the rest.
func namedArgs(rest []string, f *cleanFlags) ([]string, error) {
	var other []string
	for i := 0; i < len(rest); i++ {
		flag, value, inline := strings.Cut(rest[i], "=")
		switch flag {
		case "--delete":
			if inline {
				return nil, cli.UsageError("--delete takes no value")
			}
			f.deleteImages = true
			continue
		case "--docker-volume", "--vm-image":
		default:
			other = append(other, rest[i])
			continue
		}
		if !inline {
			if i+1 >= len(rest) {
				return nil, cli.UsageError(flag + " needs a value")
			}
			i++
			value = rest[i]
		}
		if flag == "--docker-volume" {
			if !dockerVolumeName(value) {
				return nil, cli.UsageError(fmt.Sprintf("%q is not a Docker volume's name", value))
			}
			f.volumes = append(f.volumes, value)
		} else {
			f.images = append(f.images, value)
		}
	}
	switch {
	case f.deleteImages && len(f.images) == 0:
		return nil, cli.UsageError("--delete goes with --vm-image PATH: it removes the image instead of moving it into ~/" + retiredRel)
	case len(f.volumes)+len(f.images) > 0 && len(other) > 0:
		return nil, cli.UsageError("--docker-volume and --vm-image remove only what they name: no --kind, --older-than or --emergency with them")
	}
	return other, nil
}

// namedPlan checks each named item against the machine's space report and
// plans it.
func namedPlan(space SpaceReport, f cleanFlags) (CleanReport, error) {
	if space.Status != "ok" && space.Status != "full" {
		return CleanReport{}, fmt.Errorf("%s: %s", space.Device, space.Detail)
	}
	r := CleanReport{Schema: cleanSchema, Device: space.Device, Removed: []string{}, Skipped: []string{}, Failed: []string{}, DeleteImages: f.deleteImages}
	for _, name := range f.volumes {
		found := false
		for _, v := range space.DockerVolumes {
			if v.Name == name {
				found = true
				r.Planned = append(r.Planned, SpaceEntry{Path: name, Kind: "docker-volume", KiB: v.KiB, Why: "attached to no container; docker volume rm deletes its data"})
			}
		}
		if !found {
			return CleanReport{}, fmt.Errorf("%s: no Docker volume %s attached to no container (lmice space -d %s lists them)", space.Device, name, space.Device)
		}
	}
	for _, path := range f.images {
		img, ok := diskImageFor(space.DiskImages, path)
		switch {
		case !ok:
			return CleanReport{}, fmt.Errorf("%s: %s is no VM disk image lmice space lists (lmice space -d %s lists them)", space.Device, path, space.Device)
		case img.InUse:
			return CleanReport{}, fmt.Errorf("%s: %s is in use: a running program holds it (a VM runs on it); stop it first", space.Device, entryShown(img.Path))
		case !vmImagePathOK(img.Path):
			return CleanReport{}, fmt.Errorf("%s: refusing to clean %q", space.Device, img.Path)
		}
		why := "moved into ~/" + retiredRel + ", removed there after 30 days"
		if f.deleteImages {
			why = "deleted at once (--delete)"
		}
		r.Planned = append(r.Planned, SpaceEntry{Path: img.Path, Kind: "vm-image", KiB: img.KiB, LastUsed: img.LastAccess, Why: why})
	}
	return r, nil
}

// diskImageFor is the VM disk image path names: as space lists it
// (home-relative, or absolute outside the home folder), as ~/REL, or
// absolute for one in the home folder.
func diskImageFor(images []DiskImage, path string) (DiskImage, bool) {
	path = strings.TrimPrefix(path, "~/")
	for _, img := range images {
		if img.Kind != "vm" {
			continue
		}
		if img.Path == path || !strings.HasPrefix(img.Path, "/") && strings.HasPrefix(path, "/") && strings.HasSuffix(path, "/"+img.Path) {
			return img, true
		}
	}
	return DiskImage{}, false
}

// namedQuestion is the one question before a named removal.
func namedQuestion(r CleanReport) string {
	var what []string
	var volumes, images []string
	var vk, ik uint64
	for _, e := range r.Planned {
		if e.Kind == "docker-volume" {
			volumes = append(volumes, e.Path)
			vk += e.KiB
		} else {
			images = append(images, entryShown(e.Path))
			ik += e.KiB
		}
	}
	notes := []string{}
	if len(volumes) > 0 {
		what = append(what, fmt.Sprintf("remove the Docker volume(s) %s (%s) with docker volume rm", strings.Join(volumes, ", "), humanKiB(vk)))
		notes = append(notes, "A removed volume's data is gone for good.")
	}
	if len(images) > 0 {
		if r.DeleteImages {
			what = append(what, fmt.Sprintf("delete the VM disk image(s) %s (%s)", strings.Join(images, ", "), humanKiB(ik)))
			notes = append(notes, "A deleted image is gone for good.")
		} else {
			what = append(what, fmt.Sprintf("move the VM disk image(s) %s (%s) into ~/%s", strings.Join(images, ", "), humanKiB(ik), retiredRel))
			notes = append(notes, "They free their space when clean removes them there after 30 days; until then each can be moved back.")
		}
	}
	return fmt.Sprintf("On %s: %s? %s", r.Device, strings.Join(what, ", and "), strings.Join(notes, " "))
}

// textNamed is a named removal's plan or result as text.
func textNamed(r CleanReport) string {
	if !r.Executed {
		lines := []string{fmt.Sprintf("%s: would %s", r.Device, strings.TrimPrefix(strings.SplitN(namedQuestion(r), "?", 2)[0], "On "+r.Device+": "))}
		for _, e := range r.Planned {
			lines = append(lines, fmt.Sprintf("  %9s  %s  (%s, %s)", humanKiB(e.KiB), entryShown(e.Path), e.Kind, e.Why))
		}
		return strings.Join(lines, "\n")
	}
	lines := []string{fmt.Sprintf("%s: removed %d, moved %d, freed %s.", r.Device, len(r.Removed), len(r.Moved), humanKiB(r.FreedKiB))}
	for _, m := range r.Moved {
		lines = append(lines, "  moved: "+m)
	}
	if len(r.Skipped) > 0 {
		lines = append(lines, "  skipped (changed since the scan, or now in use): "+strings.Join(r.Skipped, ", "))
	}
	if len(r.Failed) > 0 {
		lines = append(lines, "  could not remove: "+failedText(r))
	}
	return strings.Join(lines, "\n")
}

// namedClean plans, asks, removes and answers; it returns the question
// that was approved.
func namedClean(opts cli.Options, out io.Writer, m Machine, this string, f cleanFlags) (string, error) {
	plan, err := namedPlan(readSpace(m, this, false, 0), f)
	if err != nil {
		return "", err
	}
	write := func(r CleanReport) error {
		if opts.JSON {
			return cli.WriteJSON(out, r)
		}
		_, err := fmt.Fprintln(out, textNamed(r))
		return err
	}
	question := namedQuestion(plan)
	if asked := cli.Approve(opts, question); asked != nil {
		if err := write(plan); err != nil {
			return "", err
		}
		if asked == cli.ErrPlanned {
			return "", nil
		}
		return "", cli.Answered{Err: asked}
	}
	if err := removeOn(m, this, &plan, 0); err != nil {
		return question, err
	}
	if err := write(plan); err != nil {
		return question + removedText(plan), err
	}
	if len(plan.Failed) > 0 {
		return question + removedText(plan), cli.Answered{Err: fmt.Errorf("%s: %d of the named could not be cleared: %s", plan.Device, len(plan.Failed), failedText(plan))}
	}
	return question + removedText(plan), nil
}
