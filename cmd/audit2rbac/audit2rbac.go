package main

import (
	"fmt"
	"io"
	"os"

	"github.com/fairwindsops/audit2rbac"
	"github.com/spf13/cobra"
)

var version string

func main() {
	checkErr(os.Stderr, NewAudit2RBACCommand(os.Stdout, os.Stderr).Execute())
}

func checkErr(w io.Writer, err error) {
	if err != nil {
		fmt.Fprintln(w, err)
		os.Exit(1)
	}
}

// NewAudit2RBACCommand builds a new command with default options
func NewAudit2RBACCommand(stdout, stderr io.Writer) *cobra.Command {
	name := "${user}"

	config := &audit2rbac.Config{
		GeneratedPath: ".",

		ExpandMultipleNamespacesToClusterScoped: true,
		ExpandMultipleNamesToUnnamed:            true,

		Stdout: stdout,
		Stderr: stderr,

		Labels: map[string]string{
			"audit2rbac.fairwinds.com/user":      "${user}",
			"audit2rbac.fairwinds.com/generated": "true",
		},
		Annotations: map[string]string{
			"audit2rbac.fairwinds.com/version": "${version}",
		},

		OutputFormat: "yaml",
		OutputFile:   "",

		AuditSources: []string{"-"},

		Version: version,
	}

	serviceAccount := ""

	cmd := &cobra.Command{
		Use:   "audit2rbac --filename=audit.log [ --user=bob | --serviceaccount=my-namespace:my-sa ]",
		Short: "",
		Long:  "",
		Run: func(cmd *cobra.Command, args []string) {
			checkErr(stderr, config.Validate(serviceAccount, name))

			checkErr(stderr, config.Run())
		},
	}

	cmd.Flags().StringArrayVarP(&config.AuditSources, "filename", "f", config.AuditSources, "File, URL, or - for STDIN to read audit events from")

	cmd.Flags().StringVar(&config.User, "user", config.User, "User to filter audit events to and generate role bindings for")
	cmd.Flags().StringVar(&serviceAccount, "serviceaccount", serviceAccount, "Service account to filter audit events to and generate role bindings for, in format <namespace>:<name>")

	cmd.Flags().StringVarP(&config.Namespace, "namespace", "n", config.Namespace, "Namespace to filter audit events to")

	cmd.Flags().BoolVar(&config.ExpandMultipleNamespacesToClusterScoped, "expand-multi-namespace", config.ExpandMultipleNamespacesToClusterScoped, "Allow identical operations performed in more than one namespace to be performed in any namespace")
	cmd.Flags().BoolVar(&config.ExpandMultipleNamesToUnnamed, "expand-multi-name", config.ExpandMultipleNamesToUnnamed, "Allow identical operations performed on more than one resource name (e.g. 'get pods pod1' and 'get pods pod2') to be allowed on any name")

	cmd.Flags().StringVar(&name, "generate-name", name, "Name to use for generated objects")
	cmd.Flags().StringToStringVar(&config.Annotations, "generate-annotations", config.Annotations, "Annotations to add to generated objects")
	cmd.Flags().StringToStringVar(&config.Labels, "generate-labels", config.Labels, "Labels to add to generated objects")

	cmd.Flags().StringVarP(&config.OutputFormat, "output-format", "o", config.OutputFormat, "The output format to use (yaml|json)")
	cmd.Flags().StringVar(&config.OutputFile, "output-file", config.OutputFile, "The file to write generated objects to. If empty, will print to stdout only.")

	return cmd
}
