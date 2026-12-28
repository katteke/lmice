package main

import "strings"

// schedTask is what differs between lmice's Task Scheduler tasks; taskXML
// writes the rest, the same for each: run as User with the least rights,
// only while signed in, on battery too, one at a time.
type schedTask struct {
	About string // Description
	User  string // the user's SID (UserId)
	// Start is the first run (yyyy-mm-ddThh:mm:ss, local time) of Every
	// or Daily.
	Start string
	// Every repeats the task (PT30M); Daily runs it once a day at Start's
	// time instead; neither: at logon only.
	Every string
	Daily bool
	// LogonFirst puts the logon trigger before the time trigger.
	LogonFirst bool
	// LogonDelay starts it this long after each logon (PT5M); "" at once.
	LogonDelay string
	Limit      string // ExecutionTimeLimit: PT20M, PT0S for never
	// Missed starts a run that was missed (the PC was off) when it can
	// (StartWhenAvailable).
	Missed bool
	// Network is RunOnlyIfNetworkAvailable: "true", "false" or "" for
	// no such line.
	Network string
	// Restart starts it again a minute after it fails, up to 10 times.
	Restart bool
	Command string // the program
	// CommandNote is XML put after </Command> (a comment), as it is.
	CommandNote string
	// Args is the program's arguments as XML, as it is: the caller
	// escapes them (taskEscape).
	Args string
}

// taskEscape is s as XML text, quotes too (toolsschedule.go's xmlEscape,
// for a plist, leaves quotes).
func taskEscape(s string) string {
	return strings.NewReplacer("&", "&amp;", "<", "&lt;", ">", "&gt;", `"`, "&quot;").Replace(s)
}

// taskXML is the task's definition, as schtasks /Create /XML takes it.
func taskXML(t schedTask) string {
	esc := taskEscape
	var time string
	switch {
	case t.Daily:
		time = `    <CalendarTrigger>
      <StartBoundary>` + esc(t.Start) + `</StartBoundary>
      <Enabled>true</Enabled>
      <ScheduleByDay>
        <DaysInterval>1</DaysInterval>
      </ScheduleByDay>
    </CalendarTrigger>
`
	case t.Every != "":
		time = `    <TimeTrigger>
      <Repetition>
        <Interval>` + esc(t.Every) + `</Interval>
        <StopAtDurationEnd>false</StopAtDurationEnd>
      </Repetition>
      <StartBoundary>` + esc(t.Start) + `</StartBoundary>
      <Enabled>true</Enabled>
    </TimeTrigger>
`
	}
	logon := `    <LogonTrigger>
      <Enabled>true</Enabled>
      <UserId>` + esc(t.User) + `</UserId>
`
	if t.LogonDelay != "" {
		logon += `      <Delay>` + esc(t.LogonDelay) + `</Delay>
`
	}
	logon += `    </LogonTrigger>
`
	triggers := time + logon
	if t.LogonFirst {
		triggers = logon + time
	}
	var settings string
	if t.Network != "" {
		settings += `    <RunOnlyIfNetworkAvailable>` + esc(t.Network) + `</RunOnlyIfNetworkAvailable>
`
	}
	if t.Restart {
		settings += `    <RestartOnFailure>
      <Interval>PT1M</Interval>
      <Count>10</Count>
    </RestartOnFailure>
`
	}
	missed := "false"
	if t.Missed {
		missed = "true"
	}
	return `<?xml version="1.0" encoding="UTF-16"?>
<Task version="1.2" xmlns="http://schemas.microsoft.com/windows/2004/02/mit/task">
  <RegistrationInfo>
    <Author>lmice</Author>
    <Description>` + esc(t.About) + `</Description>
  </RegistrationInfo>
  <Triggers>
` + triggers + `  </Triggers>
  <Principals>
    <Principal id="Author">
      <UserId>` + esc(t.User) + `</UserId>
      <LogonType>InteractiveToken</LogonType>
      <RunLevel>LeastPrivilege</RunLevel>
    </Principal>
  </Principals>
  <Settings>
    <MultipleInstancesPolicy>IgnoreNew</MultipleInstancesPolicy>
    <DisallowStartIfOnBatteries>false</DisallowStartIfOnBatteries>
    <StopIfGoingOnBatteries>false</StopIfGoingOnBatteries>
    <ExecutionTimeLimit>` + esc(t.Limit) + `</ExecutionTimeLimit>
    <StartWhenAvailable>` + missed + `</StartWhenAvailable>
` + settings + `    <IdleSettings>
      <StopOnIdleEnd>false</StopOnIdleEnd>
      <RestartOnIdle>false</RestartOnIdle>
    </IdleSettings>
  </Settings>
  <Actions Context="Author">
    <Exec>
      <Command>` + esc(t.Command) + `</Command>` + t.CommandNote + `
      <Arguments>` + t.Args + `</Arguments>
    </Exec>
  </Actions>
</Task>
`
}
