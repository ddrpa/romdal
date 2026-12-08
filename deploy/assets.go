package deploy

import _ "embed"

//go:embed scripts/romdal-boot-guard.sh
var BootGuardScript string

//go:embed systemd/romdal-agent.service
var SystemdService string

//go:embed systemd/romdal-agent.timer
var SystemdTimer string

//go:embed sudoers/romdal-agent
var SudoersRule string
