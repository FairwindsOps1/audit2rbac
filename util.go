package audit2rbac

import (
	"bufio"
	"crypto/tls"
	"encoding/json"
	"fmt"
	"io"
	"net/http"
	"os"
	"reflect"
	"regexp"
	"sort"
	"strings"
	"sync"

	v1 "k8s.io/api/apps/v1"
	rbacv1 "k8s.io/api/rbac/v1"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	"k8s.io/apimachinery/pkg/apis/meta/v1/unstructured"
	"k8s.io/apimachinery/pkg/runtime"
	"k8s.io/apimachinery/pkg/runtime/serializer"
	k8sJSON "k8s.io/apimachinery/pkg/runtime/serializer/json"
	"k8s.io/apimachinery/pkg/util/sets"
	"k8s.io/apimachinery/pkg/util/yaml"
	"k8s.io/apiserver/pkg/apis/audit"
	auditv1 "k8s.io/apiserver/pkg/apis/audit/v1"
	auditv1alpha1 "k8s.io/apiserver/pkg/apis/audit/v1alpha1"
	auditv1beta1 "k8s.io/apiserver/pkg/apis/audit/v1beta1"
	"k8s.io/apiserver/pkg/authentication/serviceaccount"
	"k8s.io/apiserver/pkg/authentication/user"
	"k8s.io/apiserver/pkg/authorization/authorizer"
	rbacv1helper "k8s.io/kubernetes/pkg/apis/rbac/v1"
	"k8s.io/kubernetes/pkg/registry/rbac/validation"
)

func userToSubject(user user.Info) rbacv1.Subject {
	if ns, name, err := serviceaccount.SplitUsername(user.GetName()); err == nil {
		return rbacv1.Subject{Name: name, Namespace: ns, Kind: "ServiceAccount"}
	}
	return rbacv1.Subject{Name: user.GetName(), Kind: "User", APIGroup: rbacv1.GroupName}
}

func attributesToResourceRule(request authorizer.AttributesRecord, options GenerateOptions) rbacv1.PolicyRule {
	verbs := append([]string{request.Verb}, options.VerbExpansions[request.Verb]...)
	rule := rbacv1helper.NewRule(verbs...).Groups(request.APIGroup).Resources(request.Resource).RuleOrDie()
	if request.Subresource != "" {
		rule.Resources[0] = rule.Resources[0] + "/" + request.Subresource
	}
	if request.Name != "" {
		rule.ResourceNames = []string{request.Name}
	}
	return rule
}

func compactRules(rules []rbacv1.PolicyRule) []rbacv1.PolicyRule {
	compactRules, err := validation.CompactRules(rules)
	if err != nil {
		return rules
	}
	for i := range compactRules {
		compactRules[i].Verbs = sets.NewString(compactRules[i].Verbs...).List()
	}

	accumulatingRules := []rbacv1.PolicyRule{}
	for _, rule := range compactRules {
		// Non-resource rules just accumulate
		if len(rule.Resources) == 0 {
			accumulatingRules = append(accumulatingRules, rule)
			continue
		}

		accumulated := false
		// strip resource
		resourcelessRule := rule
		resourcelessRule.Resources = nil
		// strip name
		namelessRule := rule
		namelessRule.ResourceNames = nil
		for j, accumulatingRule := range accumulatingRules {
			// strip name
			namelessAccumulatingRule := accumulatingRule
			namelessAccumulatingRule.ResourceNames = nil
			if reflect.DeepEqual(namelessRule, namelessAccumulatingRule) {
				combinedNames := sets.NewString(accumulatingRule.ResourceNames...)
				combinedNames.Insert(rule.ResourceNames...)
				accumulatingRule.ResourceNames = combinedNames.List()
				accumulatingRules[j] = accumulatingRule
				accumulated = true
				break
			}

			// strip resource
			resourcelessAccumulatingRule := accumulatingRule
			resourcelessAccumulatingRule.Resources = nil
			if reflect.DeepEqual(resourcelessRule, resourcelessAccumulatingRule) {
				combinedResources := sets.NewString(accumulatingRule.Resources...)
				combinedResources.Insert(rule.Resources...)
				accumulatingRule.Resources = combinedResources.List()
				accumulatingRules[j] = accumulatingRule
				accumulated = true
				break
			}
		}
		if !accumulated {
			accumulatingRules = append(accumulatingRules, rule)
		}
	}

	sort.SliceStable(accumulatingRules, func(i, j int) bool {
		// TODO: fix upstream sorting to prioritize API group
		if c := strings.Compare(strings.Join(accumulatingRules[i].APIGroups, ","), strings.Join(accumulatingRules[j].APIGroups, ",")); c != 0 {
			return c < 0
		}
		return strings.Compare(rbacv1helper.CompactString(accumulatingRules[i]), rbacv1helper.CompactString(accumulatingRules[j])) < 0
	})
	return accumulatingRules
}

func sortRequests(requests []authorizer.AttributesRecord) {
	sort.SliceStable(requests, func(i, j int) bool {
		// non-resource < resource
		if requests[i].ResourceRequest != requests[j].ResourceRequest {
			return !requests[i].ResourceRequest
		}

		switch {
		case requests[i].ResourceRequest:
			// cluster-scoped < namespaced
			if n1, n2 := len(requests[i].Namespace) == 0, len(requests[j].Namespace) == 0; n1 != n2 {
				return n1
			}

			// unnamed < named
			if n1, n2 := len(requests[i].Name) == 0, len(requests[j].Name) == 0; n1 != n2 {
				return n1
			}

			// list < get
			if requests[i].Verb == "list" && requests[j].Verb == "get" {
				return true
			}
			if requests[i].Verb == "get" && requests[j].Verb == "list" {
				return false
			}

			// Sort by group,resource,subresource,namespace,name,verb
			if c := strings.Compare(requests[i].APIGroup, requests[j].APIGroup); c != 0 {
				return c < 0
			}
			if c := strings.Compare(requests[i].Resource, requests[j].Resource); c != 0 {
				return c < 0
			}
			if c := strings.Compare(requests[i].Subresource, requests[j].Subresource); c != 0 {
				return c < 0
			}
			if c := strings.Compare(requests[i].Namespace, requests[j].Namespace); c != 0 {
				return c < 0
			}
			if c := strings.Compare(requests[i].Name, requests[j].Name); c != 0 {
				return c < 0
			}
			if c := strings.Compare(requests[i].Verb, requests[j].Verb); c != 0 {
				return c < 0
			}

		case !requests[i].ResourceRequest:
			// Sort by verb,path
			if c := strings.Compare(requests[i].Verb, requests[j].Verb); c != 0 {
				return c < 0
			}
			if c := strings.Compare(requests[i].Path, requests[j].Path); c != 0 {
				return c < 0
			}
		}

		return false
	})
}

var (
	// Scheme knows about audit and rbac types
	Scheme = runtime.NewScheme()
	// Decoder knows how to decode audit and rbac objects
	Decoder runtime.Decoder
)

func init() {
	if err := rbacv1.AddToScheme(Scheme); err != nil {
		panic(err)
	}

	if err := auditv1.AddToScheme(Scheme); err != nil {
		panic(err)
	}
	if err := auditv1beta1.AddToScheme(Scheme); err != nil {
		panic(err)
	}
	if err := auditv1alpha1.AddToScheme(Scheme); err != nil {
		panic(err)
	}
	if err := audit.AddToScheme(Scheme); err != nil {
		panic(err)
	}

	Decoder = serializer.NewCodecFactory(Scheme).UniversalDecoder()
}

// Output writes the specified object to the specified writer in "yaml" or "json" format
func Output(w io.Writer, obj runtime.Object, format string) error {
	var s *k8sJSON.Serializer
	switch format {
	case "json":
		s = k8sJSON.NewSerializer(k8sJSON.DefaultMetaFactory, Scheme, Scheme, true)
	case "yaml":
		s = k8sJSON.NewYAMLSerializer(k8sJSON.DefaultMetaFactory, Scheme, Scheme)
		// TODO: clean up "creationTimestamp: null" upstream
		w = &stripCreationTimestamp{w}
	default:
		return fmt.Errorf("unknown format: %s", format)
	}

	codec := serializer.NewCodecFactory(Scheme).CodecForVersions(s, s, rbacv1.SchemeGroupVersion, rbacv1.SchemeGroupVersion)

	return codec.Encode(obj, w)
}

type stripCreationTimestamp struct {
	w io.Writer
}

func (s *stripCreationTimestamp) Write(p []byte) (n int, err error) {
	p2 := strings.Replace(string(p), "\n  creationTimestamp: null\n", "\n", -1)
	n, err = s.w.Write([]byte(p2))
	if n == len(p2) {
		n = len(p)
	}
	return n, err
}

func sanitizeName(s string) string {
	return strings.ToLower(string(regexp.MustCompile(`[^a-zA-Z0-9:]`).ReplaceAll([]byte(s), []byte("-"))))
}

func sanitizeLabel(label map[string]string) map[string]string {
	sanitizedLabel := map[string]string{}
	for k, v := range label {
		sanitizedLabel[k] = sanitizeLabelValue(v)
	}
	return sanitizedLabel
}
func sanitizeLabelValue(s string) string {
	return strings.ToLower(string(regexp.MustCompile(`[^a-zA-Z0-9]`).ReplaceAll([]byte(s), []byte("-"))))
}

func openStreams(sources []string) ([]io.ReadCloser, []error) {
	streams := []io.ReadCloser{}
	errors := []error{}

	client := &http.Client{Transport: &http.Transport{TLSClientConfig: &tls.Config{InsecureSkipVerify: true}}}
	for _, source := range sources {
		if strings.HasPrefix(source, "http://") || strings.HasPrefix(source, "https://") {
			req, err := http.NewRequest("GET", source, nil)
			if err != nil {
				errors = append(errors, err)
				continue
			}

			req.Header.Set("User-Agent", "audit2rbac")

			resp, err := client.Do(req)
			if err != nil {
				errors = append(errors, err)
			} else if resp.StatusCode != http.StatusOK {
				resp.Body.Close()
				errors = append(errors, fmt.Errorf("error fetching %s: %d", source, resp.StatusCode))
			} else {
				streams = append(streams, resp.Body)
			}
		} else if source == "-" {
			streams = append(streams, os.Stdin)
		} else {
			f, err := os.Open(source)
			if err != nil {
				errors = append(errors, err)
			} else {
				streams = append(streams, f)
			}
		}
	}

	return streams, errors
}

type streamObject struct {
	obj runtime.Object
	err error
}

// decoder can decode streaming json, yaml docs, single json objects, single yaml objects
type decoder interface {
	Decode(into interface{}) error
}

func streamingDecoder(r io.ReadCloser) decoder {
	buffer := bufio.NewReaderSize(r, 1024)
	b, _ := buffer.Peek(1)
	if string(b) == "{" {
		return json.NewDecoder(buffer)
	}
	return yaml.NewYAMLToJSONDecoder(buffer)

}

func stream(sources []io.ReadCloser) <-chan *streamObject {
	out := make(chan *streamObject)

	wg := &sync.WaitGroup{}
	for i := range sources {
		wg.Add(1)
		go func(r io.ReadCloser) {
			defer wg.Done()
			defer r.Close()
			d := streamingDecoder(r)
			for {
				obj := &unstructured.Unstructured{}
				err := d.Decode(obj)
				switch {
				case err == io.EOF:
					return
				case err != nil:
					out <- &streamObject{err: err}
				default:
					out <- &streamObject{obj: obj}
				}
			}
		}(sources[i])
	}

	go func() {
		wg.Wait()
		close(out)
	}()

	return out
}

func flatten(in <-chan *streamObject) <-chan *streamObject {
	out := make(chan *streamObject)

	v1List := v1.SchemeGroupVersion.WithKind("List")

	go func() {
		defer close(out)
		for result := range in {
			if result.err != nil {
				out <- result
				continue
			}

			if result.obj.GetObjectKind().GroupVersionKind() != v1List {
				out <- result
				continue
			}

			data, err := json.Marshal(result.obj)
			if err != nil {
				out <- &streamObject{err: err}
				continue
			}

			list := &unstructured.UnstructuredList{}
			if err := list.UnmarshalJSON(data); err != nil {
				out <- &streamObject{err: err}
				continue
			}

			for _, item := range list.Items {
				out <- &streamObject{obj: &item}
			}
		}
	}()
	return out
}

func typecast(in <-chan *streamObject, creator runtime.ObjectCreater) <-chan *streamObject {
	out := make(chan *streamObject)

	go func() {
		defer close(out)
		for result := range in {
			if result.err != nil {
				out <- result
				continue
			}

			typed, err := creator.New(result.obj.GetObjectKind().GroupVersionKind())
			if err != nil {
				out <- &streamObject{err: err}
				continue
			}

			unstructuredObject, ok := result.obj.(*unstructured.Unstructured)
			if !ok {
				out <- &streamObject{err: fmt.Errorf("expected *unstructured.Unstructured, got %T", result.obj)}
			}

			if err := runtime.DefaultUnstructuredConverter.FromUnstructured(unstructuredObject.Object, typed); err != nil {
				out <- &streamObject{err: err}
				continue
			}

			out <- &streamObject{obj: typed}
		}
	}()
	return out
}

func convertinternal(in <-chan *streamObject, convertor runtime.ObjectConvertor) <-chan *streamObject {
	out := make(chan *streamObject)

	go func() {
		defer close(out)
		for result := range in {
			if result.err != nil {
				out <- result
				continue
			}

			gv := result.obj.GetObjectKind().GroupVersionKind().GroupVersion()
			if gv.Version == "" || gv.Version == runtime.APIVersionInternal {
				out <- result
				continue
			}

			gv.Version = runtime.APIVersionInternal
			converted, err := convertor.ConvertToVersion(result.obj, gv)
			if err != nil {
				out <- &streamObject{err: err}
				continue
			}

			out <- &streamObject{obj: converted}
		}
	}()
	return out
}

func filterEvents(in <-chan *streamObject, filters ...func(*audit.Event) bool) <-chan *streamObject {
	out := make(chan *streamObject)

	go func() {
		defer close(out)
		for result := range in {
			if result.err != nil {
				out <- result
				continue
			}

			event, ok := result.obj.(*audit.Event)
			if !ok {
				out <- &streamObject{err: fmt.Errorf("expected *audit.Event, got %T", result.obj)}
				continue
			}

			include := true
			for _, filter := range filters {
				include = filter(event)
				if !include {
					break
				}
			}

			if include {
				out <- result
			}
		}
	}()

	return out
}

func eventToAttributes(event *audit.Event) authorizer.AttributesRecord {
	eventUser := &event.User
	if event.ImpersonatedUser != nil {
		eventUser = event.ImpersonatedUser
	}

	attrs := authorizer.AttributesRecord{
		Verb: event.Verb,
		Path: event.RequestURI,
		User: &user.DefaultInfo{
			Name:   eventUser.Username,
			Groups: eventUser.Groups,
		},
	}

	if event.ObjectRef != nil {
		attrs.ResourceRequest = true
		attrs.Namespace = event.ObjectRef.Namespace
		attrs.Name = event.ObjectRef.Name
		attrs.Resource = event.ObjectRef.Resource
		attrs.Subresource = event.ObjectRef.Subresource
		attrs.APIGroup = event.ObjectRef.APIGroup
		attrs.APIVersion = event.ObjectRef.APIVersion
	}

	return attrs
}

func getDiscoveryRoles() RBACObjects {
	return RBACObjects{
		ClusterRoles: []*rbacv1.ClusterRole{
			{
				ObjectMeta: metav1.ObjectMeta{Name: "system:discovery"},
				Rules: []rbacv1.PolicyRule{
					rbacv1helper.NewRule("get").URLs("/healthz", "/version", "/swagger*", "/openapi*", "/api*").RuleOrDie(),
				},
			},
		},
		ClusterRoleBindings: []*rbacv1.ClusterRoleBinding{
			{
				ObjectMeta: metav1.ObjectMeta{Name: "system:discovery"},
				Subjects: []rbacv1.Subject{
					{Kind: rbacv1.GroupKind, APIGroup: rbacv1.GroupName, Name: "system:authenticated"},
					{Kind: rbacv1.GroupKind, APIGroup: rbacv1.GroupName, Name: "system:unauthenticated"},
				},
				RoleRef: rbacv1.RoleRef{APIGroup: rbacv1.GroupName, Kind: "ClusterRole", Name: "system:discovery"},
			},
		},
	}
}
