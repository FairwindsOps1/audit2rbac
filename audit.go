package audit2rbac

import (
	"bufio"
	"errors"
	"fmt"
	"io"
	"os"
	"strings"

	"k8s.io/apiserver/pkg/apis/audit"
	"k8s.io/apiserver/pkg/authentication/serviceaccount"
	"k8s.io/apiserver/pkg/authorization/authorizer"
)

// Config is the audit to RBAC configuration
type Config struct {
	// AuditSources is a list of files, URLs or - for STDIN.
	// Format must be JSON event.v1alpha1.audit.k8s.io, event.v1beta1.audit.k8s.io,  event.v1.audit.k8s.io objects, one per line
	AuditSources []string

	// ExistingObjectFiles is a list of files or URLs.
	// Format must be JSON or YAML RBAC objects or List.v1 objects.
	ExistingRBACObjectSources []string

	// User to filter audit events to and generate roles for
	User string

	// Namespace limits the audit events considered to the specified namespace
	Namespace string

	// Directory to write generated roles to. Defaults to current directory.
	GeneratedPath string
	// Name for generated objects. Defaults to "audit2rbac:<user>"
	Name string
	// Labels to apply to generated object names.
	Labels map[string]string
	// Annotations to apply to generated object names.
	Annotations map[string]string

	// If the same operation is performed in multiple namespaces, expand the permission to allow it in any namespace
	ExpandMultipleNamespacesToClusterScoped bool
	// If the same operation is performed on resources with different names, expand the permission to allow it on any name
	ExpandMultipleNamesToUnnamed bool

	Stdout io.Writer
	Stderr io.Writer

	// OutputFormat is the format to use. Either yaml or json
	OutputFormat string
	// OutputFile is the director to write the outputs to
	OutputFile string
	// OutputWriter is a bufio.Writer for writing files
	OutputWriter *bufio.Writer

	Version string
}

// Validate is a helper utility to validate and complete the options
func (c *Config) Validate(serviceAccount string, name string) error {

	if len(c.AuditSources) == 0 {
		return fmt.Errorf("an audit source is required")
	}

	if c.OutputFormat != "yaml" && c.OutputFormat != "json" {
		return fmt.Errorf("output format must be one of (yaml|json)")
	}

	if len(serviceAccount) > 0 && len(c.User) > 0 {
		return fmt.Errorf("cannot set both user and service account")
	}
	if len(serviceAccount) > 0 {
		parts := strings.Split(serviceAccount, ":")
		if len(parts) != 2 || parts[0] == "" || parts[1] == "" {
			return fmt.Errorf("service account must be in the format <namespace>:<name>")
		}
		c.User = serviceaccount.MakeUsername(parts[0], parts[1])
	}

	c.templateMetadata()

	if len(name) > 0 {
		name = strings.Replace(name, "${user}", sanitizeName(c.User), -1)
		name = strings.Replace(name, "${version}", sanitizeName(c.Version), -1)
		c.Name = name
	}

	if c.Stderr == nil {
		c.Stderr = os.Stderr
	}
	if c.Stdout == nil {
		c.Stdout = os.Stdout
	}

	if c.OutputFile != "" {
		info, err := os.Stat(c.OutputFile)
		if err != nil {
			if !os.IsNotExist(err) {
				return err
			}
		} else {
			if info.IsDir() {
				return fmt.Errorf("output-file must not be a directory")
			}
		}
		// TODO: Don't truncate the file, but use it as input for existing roles to be appended
		file, err := os.Create(c.OutputFile)
		if err != nil {
			return err
		}
		c.OutputWriter = bufio.NewWriter(file)
	} else {
		c.OutputWriter = bufio.NewWriter(os.Stdout)
	}

	return nil
}

// Run is starting point for the utility
func (c *Config) Run() error {
	hasErrors := false

	generated, errGenerate := c.GenerateObjects()
	if errGenerate != nil {
		fmt.Fprintf(c.Stderr, "error generating rules: %v\n", errGenerate)
		hasErrors = true
	}

	err := c.Output(generated)
	if err != nil {
		hasErrors = true
		fmt.Println(err)
	}

	fmt.Fprintln(c.Stderr, "\nComplete!")

	if hasErrors {
		return fmt.Errorf("errors occurred reading audit events")
	}
	return nil
}

func (c Config) GenerateObjects() (*RBACObjects, error) {
	hasErrors := false

	fmt.Fprintln(c.Stderr, "Opening audit source(s)...")

	streams, streamErrors := openStreams(c.AuditSources)
	for _, err := range streamErrors {
		hasErrors = true
		fmt.Fprintln(os.Stderr, err)
	}

	fmt.Fprint(c.Stderr, "Loading events...")
	results := stream(streams)
	results = flatten(results)
	results = typecast(results, Scheme)
	results = convertinternal(results, Scheme)
	results = filterEvents(results,
		func(event *audit.Event) bool {
			eventUser := &event.User
			if event.ImpersonatedUser != nil {
				eventUser = event.ImpersonatedUser
			}
			return eventUser.Username == c.User
		},
		func(event *audit.Event) bool {
			return c.Namespace == "" || (event.ObjectRef != nil && c.Namespace == event.ObjectRef.Namespace)
		},
	)

	attributes := []authorizer.AttributesRecord{}
	for result := range results {
		if result.err != nil {
			hasErrors = true
			fmt.Fprintln(c.Stderr, result.err)
			continue
		}

		attrs := eventToAttributes(result.obj.(*audit.Event))
		attributes = append(attributes, attrs)
		if len(attributes)%100 == 0 {
			fmt.Fprintf(c.Stderr, ".")
		}
	}
	fmt.Fprintln(c.Stderr)

	if len(attributes) == 0 {
		message := fmt.Sprintf("No audit events matched user %s", c.User)
		if len(c.Namespace) > 0 {
			message += fmt.Sprintf(" in namespace %s", c.Namespace)
		}
		return nil, errors.New(message)
	}

	fmt.Fprintln(c.Stderr, "Evaluating API calls...")

	opts := DefaultGenerateOptions()
	opts.Labels = c.Labels
	opts.Annotations = c.Annotations
	opts.Name = c.Name
	opts.ExpandMultipleNamespacesToClusterScoped = c.ExpandMultipleNamespacesToClusterScoped
	opts.ExpandMultipleNamesToUnnamed = c.ExpandMultipleNamesToUnnamed

	fmt.Fprintln(c.Stderr, "Generating roles...")
	generated := NewGenerator(getDiscoveryRoles(), attributes, opts).Generate()

	if hasErrors {
		return nil, fmt.Errorf("errors encountered generating rules")
	}
	return generated, nil
}

func (c Config) Output(generated *RBACObjects) error {
	hasErrors := false
	firstSeparator := true

	printSeparator := func() {

		if firstSeparator {
			firstSeparator = false
			return
		}
		if c.OutputFormat == "yaml" {
			fmt.Fprintln(c.OutputWriter, "---")
		}
		if c.OutputFormat == "json" {
			fmt.Fprintln(c.OutputWriter, "")
		}

	}

	for _, obj := range generated.Roles {
		printSeparator()
		if err := Output(c.OutputWriter, obj, c.OutputFormat); err != nil {
			hasErrors = true
			fmt.Fprintln(c.Stderr, err)
		}
	}
	for _, obj := range generated.ClusterRoles {
		printSeparator()
		if err := Output(c.OutputWriter, obj, c.OutputFormat); err != nil {
			hasErrors = true
			fmt.Fprintln(c.Stderr, err)
		}
	}
	for _, obj := range generated.RoleBindings {
		printSeparator()
		if err := Output(c.OutputWriter, obj, c.OutputFormat); err != nil {
			hasErrors = true
			fmt.Fprintln(c.Stderr, err)
		}
	}
	for _, obj := range generated.ClusterRoleBindings {
		printSeparator()
		if err := Output(c.OutputWriter, obj, c.OutputFormat); err != nil {
			hasErrors = true
			fmt.Fprintln(c.Stderr, err)
		}
	}

	if err := c.OutputWriter.Flush(); err != nil {
		hasErrors = true
		fmt.Fprintln(c.Stderr, err)
	}

	if hasErrors {
		return fmt.Errorf("errors occurred writing output")
	}
	return nil

}

func (c *Config) templateMetadata() {
	c.Labels = mapReplace(c.Labels, "${user}", c.User)
	c.Labels = mapReplace(c.Labels, "${version}", c.Version)
	c.Labels = sanitizeLabel(c.Labels)

	c.Annotations = mapReplace(c.Annotations, "${user}", c.User)
	c.Annotations = mapReplace(c.Annotations, "${version}", c.Version)
}

func mapReplace(mapInput map[string]string, template, value string) map[string]string {
	outputMap := map[string]string{}
	for k, v := range mapInput {
		k = strings.TrimSpace(k)
		v = strings.TrimSpace(v)

		k = strings.Replace(k, template, value, -1)
		v = strings.Replace(v, template, value, -1)

		outputMap[k] = v
	}
	return outputMap
}
