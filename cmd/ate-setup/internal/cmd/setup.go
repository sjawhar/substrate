// Copyright 2026 The Agent Substrate Authors
//
// Licensed under the Apache License, Version 2.0 (the "License");
// you may not use this file except in compliance with the License.
// You may obtain a copy of the License at
//
//     http://www.apache.org/licenses/LICENSE-2.0
//
// Unless required by applicable law or agreed to in writing, software
// distributed under the License is distributed on an "AS IS" BASIS,
// WITHOUT WARRANTIES OR CONDITIONS OF ANY KIND, either express or implied.
// See the License for the specific language governing permissions and
// limitations under the License.

package cmd

import (
	"github.com/spf13/cobra"

	"go.ate.dev/substrate/cmd/ate-setup/internal/steps"
)

var setupCmd = &cobra.Command{
	Use:   "setup",
	Short: "Set up optional cluster add-ons",
}

var setupCSICmd = &cobra.Command{
	Use:   "csi [driver]",
	Short: "Set up the hostpath and/or NFS CSI drivers",
	Long: `Install CSI drivers for external volumes.

Driver options: nfs (default), nfs-driver-only, hostpath, both, none.
The hostpath driver requires single-node Kind.

Use nfs-driver-only with an existing NFS server. It does not install the
bundled NFS server or create an ExternalVolumeClass. Supply the server and
share in each class you create.

With the ExternalVolumes preview gate enabled, setup registers the selected
CsiDriver resources. The bundled NFS and hostpath modes also register their
demo classes. Run "setup csi" after "deploy ate-system", or pass --setup-csi
to "deploy ate-system".`,
	// Rejecting an unknown driver here rather than in the step means it costs
	// nothing: cobra validates arguments before the root command loads the
	// configuration and connects to a cluster.
	Args: func(cmd *cobra.Command, args []string) error {
		if err := cobra.MaximumNArgs(1)(cmd, args); err != nil {
			return err
		}
		return steps.ValidateCSIDriver(csiDriver(args))
	},
	RunE: func(cmd *cobra.Command, args []string) error {
		driver := csiDriver(args)
		if err := env.SetupCSI(cmd.Context(), driver); err != nil {
			return err
		}
		if err := env.RegisterCSIDrivers(cmd.Context(), driver); err != nil {
			return err
		}
		return env.RegisterExternalVolumeClasses(cmd.Context(), driver)
	},
}

// csiDriver is the driver `setup csi` was asked for, defaulting as the shell
// installer's setup_csi did.
func csiDriver(args []string) string {
	if len(args) > 0 {
		return args[0]
	}
	return "nfs"
}

func init() {
	rootCmd.AddCommand(setupCmd)
	setupCmd.AddCommand(setupCSICmd)
}
