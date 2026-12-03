package filter

import (
	"context"
	"errors"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"testing"

	"github.com/google/go-cmp/cmp"
	"github.com/google/go-cmp/cmp/cmpopts"
	"github.com/google/osv-scalibr/enricher"
	"github.com/google/osv-scalibr/extractor"
	"github.com/google/osv-scalibr/extractor/filesystem"
	"github.com/google/osv-scalibr/extractor/filesystem/language/golang/gobinary"
	"github.com/google/osv-scalibr/extractor/filesystem/language/golang/gomod"
	"github.com/google/osv-scalibr/extractor/filesystem/language/golang/gowork"
	"github.com/google/osv-scalibr/extractor/filesystem/language/java/pomxml"
	"github.com/google/osv-scalibr/extractor/filesystem/language/python/requirements"
	dpkgmeta "github.com/google/osv-scalibr/extractor/filesystem/os/dpkg/metadata"
	scalibrfs "github.com/google/osv-scalibr/fs"
	"github.com/google/osv-scalibr/inventory"
	"github.com/google/osv-scalibr/plugin"
	"github.com/google/osv-scalibr/purl"
	"github.com/google/osv-scanner/v2/internal/config"
)

func TestAnnotator_Annotate(t *testing.T) {
	t.Parallel()

	pkgScannable := &extractor.Package{
		Name:     "foo",
		Version:  "1.0.0",
		PURLType: purl.TypeNPM,
	}
	pkgUnscannableNoVersion := &extractor.Package{
		Name:     "bar",
		PURLType: purl.TypeNPM,
	}
	pkgUnscannableShortHash := &extractor.Package{
		Name: "short-hash",
		SourceCode: &extractor.SourceCodeIdentifier{
			Commit: "1234abc",
		},
		PURLType: purl.TypeNPM,
	}
	pkgScannableFullHash := &extractor.Package{
		Name: "full-hash",
		SourceCode: &extractor.SourceCodeIdentifier{
			Commit: "1234567890abcdef1234567890abcdef12345678",
		},
		PURLType: purl.TypeNPM,
	}
	pkgLinuxKernel := &extractor.Package{
		Name:     "linux",
		Version:  "6.1.0",
		PURLType: purl.TypeDebian,
		Metadata: &dpkgmeta.Metadata{
			OSID:        "debian",
			OSVersionID: "12",
		},
	}
	pkgIgnored := &extractor.Package{
		Name:     "ignored-pkg",
		Version:  "1.2.3",
		PURLType: purl.TypeNPM,
	}
	pkgSBOMVersionlessPURL := &extractor.Package{
		Name:     "lodash",
		Version:  "4.17.16",
		PURLType: purl.TypeNPM,
		Plugins:  []string{"sbom/cdx"},
	}

	tests := []struct {
		name                 string
		isContainerScan      bool
		showAllPackages      bool
		configManager        *config.Manager
		inputPackages        []*extractor.Package
		wantPackages         []*extractor.Package
		wantFilteredPackages []*extractor.Package
	}{
		{
			name:            "basic_scannable_packages",
			isContainerScan: false,
			showAllPackages: false,
			inputPackages:   []*extractor.Package{pkgScannable, pkgScannableFullHash},
			wantPackages:    []*extractor.Package{pkgScannable, pkgScannableFullHash},
		},
		{
			name:                 "filter_unscannable_without_all_packages",
			isContainerScan:      false,
			showAllPackages:      false,
			inputPackages:        []*extractor.Package{pkgScannable, pkgUnscannableNoVersion, pkgUnscannableShortHash},
			wantPackages:         []*extractor.Package{pkgScannable},
			wantFilteredPackages: nil,
		},
		{
			name:                 "filter_unscannable_with_all_packages",
			isContainerScan:      false,
			showAllPackages:      true,
			inputPackages:        []*extractor.Package{pkgScannable, pkgUnscannableNoVersion, pkgUnscannableShortHash},
			wantPackages:         []*extractor.Package{pkgScannable},
			wantFilteredPackages: []*extractor.Package{pkgUnscannableNoVersion, pkgUnscannableShortHash},
		},
		{
			name:            "container_scan_filters_linux_kernel",
			isContainerScan: true,
			showAllPackages: false,
			inputPackages:   []*extractor.Package{pkgScannable, pkgLinuxKernel},
			wantPackages:    []*extractor.Package{pkgScannable},
		},
		{
			name:            "non_container_scan_keeps_linux_kernel",
			isContainerScan: false,
			showAllPackages: false,
			inputPackages:   []*extractor.Package{pkgScannable, pkgLinuxKernel},
			wantPackages:    []*extractor.Package{pkgScannable, pkgLinuxKernel},
		},
		{
			name:            "filter_ignored_packages",
			isContainerScan: false,
			showAllPackages: false,
			configManager: &config.Manager{
				OverrideConfig: &config.Config{
					PackageOverrides: []*config.PackageOverrideEntry{
						{
							Name:      "ignored-pkg",
							Ecosystem: "npm",
							Ignore:    true,
						},
					},
				},
			},
			inputPackages: []*extractor.Package{pkgScannable, pkgIgnored},
			wantPackages:  []*extractor.Package{pkgScannable},
		},
		{
			name:            "sbom_with_version_and_versionless_purl_is_scannable",
			isContainerScan: false,
			showAllPackages: false,
			inputPackages:   []*extractor.Package{pkgSBOMVersionlessPURL},
			wantPackages:    []*extractor.Package{pkgSBOMVersionlessPURL},
		},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			t.Parallel()

			a := NewAnnotator(tt.configManager, tt.isContainerScan, tt.showAllPackages, nil)
			results := &inventory.Inventory{Packages: tt.inputPackages}

			err := a.Annotate(context.Background(), nil, results)
			if err != nil {
				t.Fatalf("Annotate() error = %v", err)
			}

			opt := cmpopts.SortSlices(func(a, b *extractor.Package) bool { return a.Name < b.Name })
			if diff := cmp.Diff(tt.wantPackages, results.Packages, opt); diff != "" {
				t.Errorf("Annotate() packages mismatch (-want +got):\n%s", diff)
			}

			if diff := cmp.Diff(tt.wantFilteredPackages, a.FilteredPackages(), opt); diff != "" {
				t.Errorf("Annotate() filtered packages mismatch (-want +got):\n%s", diff)
			}
		})
	}
}

func TestAnnotator_Annotate_GoStdlib(t *testing.T) {
	t.Parallel()

	// these are created per test as the annotator can modify the package version
	goModStdlib := func(version string) *extractor.Package {
		return &extractor.Package{
			Name:     "stdlib",
			Version:  version,
			PURLType: purl.TypeGolang,
			Plugins:  []string{gomod.Name},
		}
	}
	goWorkStdlib := func(version string) *extractor.Package {
		return &extractor.Package{
			Name:     "stdlib",
			Version:  version,
			PURLType: purl.TypeGolang,
			Plugins:  []string{gowork.Name},
		}
	}
	goBinaryStdlib := func(version string) *extractor.Package {
		return &extractor.Package{
			Name:     "go",
			Version:  version,
			PURLType: purl.TypeGolang,
			Plugins:  []string{gobinary.Name},
		}
	}
	withConfig := func(cfg config.Config) *config.Manager {
		return &config.Manager{OverrideConfig: &cfg}
	}

	tests := []struct {
		name            string
		isContainerScan bool
		configManager   *config.Manager
		inputPackages   []*extractor.Package
		wantPackages    []*extractor.Package
	}{
		{
			name:          "go_mod_stdlib_is_filtered_by_default",
			configManager: withConfig(config.Config{}),
			inputPackages: []*extractor.Package{goModStdlib("1.21.0")},
			wantPackages:  []*extractor.Package{},
		},
		{
			name:          "go_mod_stdlib_is_filtered_by_default_even_with_override",
			configManager: withConfig(config.Config{GoVersionOverride: "1.25.0"}),
			inputPackages: []*extractor.Package{goModStdlib("1.21.0")},
			wantPackages:  []*extractor.Package{},
		},
		{
			name:          "go_mod_stdlib_is_kept_when_scanning_go_mod_version",
			configManager: withConfig(config.Config{ScanGoModVersion: true}),
			inputPackages: []*extractor.Package{goModStdlib("1.21.0")},
			wantPackages:  []*extractor.Package{goModStdlib("1.21.0")},
		},
		{
			name:          "go_mod_stdlib_version_is_overridden",
			configManager: withConfig(config.Config{ScanGoModVersion: true, GoVersionOverride: "1.25.0"}),
			inputPackages: []*extractor.Package{goModStdlib("1.21.0")},
			wantPackages:  []*extractor.Package{goModStdlib("1.25.0")},
		},
		{
			name:          "go_work_stdlib_is_filtered_by_default",
			configManager: withConfig(config.Config{}),
			inputPackages: []*extractor.Package{goWorkStdlib("1.21.0")},
			wantPackages:  []*extractor.Package{},
		},
		{
			name:          "go_work_stdlib_is_filtered_by_default_even_with_override",
			configManager: withConfig(config.Config{GoVersionOverride: "1.25.0"}),
			inputPackages: []*extractor.Package{goWorkStdlib("1.21.0")},
			wantPackages:  []*extractor.Package{},
		},
		{
			name:          "go_work_stdlib_is_kept_when_scanning_go_mod_version",
			configManager: withConfig(config.Config{ScanGoModVersion: true}),
			inputPackages: []*extractor.Package{goWorkStdlib("1.21.0")},
			wantPackages:  []*extractor.Package{goWorkStdlib("1.21.0")},
		},
		{
			name:          "go_work_stdlib_version_is_overridden",
			configManager: withConfig(config.Config{ScanGoModVersion: true, GoVersionOverride: "1.25.0"}),
			inputPackages: []*extractor.Package{goWorkStdlib("1.21.0")},
			wantPackages:  []*extractor.Package{goWorkStdlib("1.25.0")},
		},
		{
			name:          "go_binary_stdlib_is_kept_by_default",
			configManager: withConfig(config.Config{}),
			inputPackages: []*extractor.Package{goBinaryStdlib("1.21.0")},
			wantPackages:  []*extractor.Package{goBinaryStdlib("1.21.0")},
		},
		{
			name:          "go_binary_stdlib_version_is_overridden",
			configManager: withConfig(config.Config{GoVersionOverride: "1.25.0"}),
			inputPackages: []*extractor.Package{goBinaryStdlib("1.21.0")},
			wantPackages:  []*extractor.Package{goBinaryStdlib("1.25.0")},
		},
		{
			name:            "container_scans_are_not_affected",
			isContainerScan: true,
			configManager:   withConfig(config.Config{GoVersionOverride: "1.25.0"}),
			inputPackages:   []*extractor.Package{goModStdlib("1.21.0"), goWorkStdlib("1.21.0"), goBinaryStdlib("1.21.0")},
			wantPackages:    []*extractor.Package{goModStdlib("1.21.0"), goWorkStdlib("1.21.0"), goBinaryStdlib("1.21.0")},
		},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			t.Parallel()

			a := NewAnnotator(tt.configManager, tt.isContainerScan, false, nil)
			results := &inventory.Inventory{Packages: tt.inputPackages}

			err := a.Annotate(context.Background(), nil, results)
			if err != nil {
				t.Fatalf("Annotate() error = %v", err)
			}

			opts := []cmp.Option{
				cmpopts.EquateEmpty(),
				cmpopts.SortSlices(func(a, b *extractor.Package) bool { return a.Plugins[0] < b.Plugins[0] }),
			}
			if diff := cmp.Diff(tt.wantPackages, results.Packages, opts...); diff != "" {
				t.Errorf("Annotate() packages mismatch (-want +got):\n%s", diff)
			}
		})
	}
}

func TestAnnotator_VersionlessPackagesForTransitiveResolution(t *testing.T) {
	t.Parallel()

	flask := &extractor.Package{
		Name: "flask", Version: "2.0.1", PURLType: purl.TypePyPi,
		Plugins:  []string{requirements.Name},
		Metadata: &requirements.Metadata{Requirement: "flask==2.0.1"},
	}
	requestsPkg := &extractor.Package{
		Name: "requests", PURLType: purl.TypePyPi,
		Plugins:  []string{requirements.Name},
		Metadata: &requirements.Metadata{Requirement: "requests"},
	}
	werkzeug := &extractor.Package{
		Name: "werkzeug", PURLType: purl.TypePyPi,
		Plugins:  []string{requirements.Name},
		Metadata: &requirements.Metadata{Requirement: "werkzeug>=2.0,<3"},
	}
	starter := &extractor.Package{
		Name: "org.springframework.boot:spring-boot-starter-web", PURLType: purl.TypeMaven,
		Plugins: []string{pomxml.Name},
	}
	junit := &extractor.Package{
		Name: "junit:junit", Version: "4.12", PURLType: purl.TypeMaven,
		Plugins: []string{pomxml.Name},
	}
	npmEmpty := &extractor.Package{Name: "left-pad", PURLType: purl.TypeNPM}
	unknownMaven := &extractor.Package{
		Name: "unknown", PURLType: purl.TypeMaven, Plugins: []string{pomxml.Name},
	}
	shortHash := &extractor.Package{
		Name: "short-hash", PURLType: purl.TypePyPi, Plugins: []string{requirements.Name},
		SourceCode: &extractor.SourceCodeIdentifier{Commit: "abc1234"},
	}

	requirementsOnly := map[string]struct{}{requirements.Name: {}}
	both := map[string]struct{}{requirements.Name: {}, pomxml.Name: {}}
	input := []*extractor.Package{flask, requestsPkg, werkzeug, starter, junit, npmEmpty, unknownMaven, shortHash}

	tests := []struct {
		name            string
		resolverPlugins map[string]struct{}
		showAllPackages bool
		configManager   *config.Manager
		wantNames       []string
		wantFiltered    []string
	}{
		{
			name:      "no_resolver_drops_versionless_packages",
			wantNames: []string{"flask", "junit:junit"},
		},
		{
			name:            "requirements_resolver_keeps_unpinned_and_compound_entries",
			resolverPlugins: requirementsOnly,
			wantNames:       []string{"flask", "junit:junit", "requests", "werkzeug"},
		},
		{
			name:            "pom_resolver_keeps_parent_version_dependency",
			resolverPlugins: map[string]struct{}{pomxml.Name: {}},
			wantNames:       []string{"flask", "junit:junit", "org.springframework.boot:spring-boot-starter-web"},
		},
		{
			name:            "both_resolvers_keep_requirements_and_maven_only",
			resolverPlugins: both,
			wantNames:       []string{"flask", "junit:junit", "org.springframework.boot:spring-boot-starter-web", "requests", "werkzeug"},
		},
		{
			name:            "ignored_versionless_requirement_is_still_filtered",
			resolverPlugins: both,
			configManager: &config.Manager{
				OverrideConfig: &config.Config{
					PackageOverrides: []*config.PackageOverrideEntry{{
						Name:   "requests",
						Ignore: true,
					}},
				},
			},
			wantNames: []string{"flask", "junit:junit", "org.springframework.boot:spring-boot-starter-web", "werkzeug"},
		},
		{
			name:            "show_all_packages_records_only_packages_that_were_dropped",
			resolverPlugins: both,
			showAllPackages: true,
			wantNames:       []string{"flask", "junit:junit", "org.springframework.boot:spring-boot-starter-web", "requests", "werkzeug"},
			wantFiltered:    []string{"left-pad", "short-hash", "unknown"},
		},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			t.Parallel()

			a := NewAnnotator(tt.configManager, false, tt.showAllPackages, tt.resolverPlugins)
			results := &inventory.Inventory{Packages: slices.Clone(input)}
			if err := a.Annotate(context.Background(), nil, results); err != nil {
				t.Fatalf("Annotate() error = %v", err)
			}

			if diff := cmp.Diff(tt.wantNames, packageNames(results.Packages)); diff != "" {
				t.Errorf("Annotate() package names mismatch (-want +got):\n%s", diff)
			}
			if diff := cmp.Diff(tt.wantFiltered, packageNames(a.FilteredPackages()), cmpopts.EquateEmpty()); diff != "" {
				t.Errorf("Annotate() filtered names mismatch (-want +got):\n%s", diff)
			}
		})
	}
}

func TestAnnotator_RequirementsExtractorRegression(t *testing.T) {
	t.Parallel()

	const file = "flask==2.0.1\nrequests\nwerkzeug>=2.0,<3\n"
	ex := requirements.Extractor{}
	inv, err := ex.Extract(context.Background(), &filesystem.ScanInput{
		Path:   "requirements.txt",
		Reader: strings.NewReader(file),
	})
	if err != nil {
		t.Fatalf("Extract() error = %v", err)
	}
	for _, pkg := range inv.Packages {
		// The filesystem runner tags packages with the extractor name. Extract itself does not.
		pkg.Plugins = []string{requirements.Name}
	}

	gotReqs := map[string]string{}
	for _, pkg := range inv.Packages {
		meta, ok := pkg.Metadata.(*requirements.Metadata)
		if !ok {
			t.Fatalf("package %s metadata type = %T", pkg.Name, pkg.Metadata)
		}
		gotReqs[pkg.Name] = pkg.Version + "|" + meta.Requirement
	}
	wantReqs := map[string]string{
		"flask":    "2.0.1|flask==2.0.1",
		"requests": "|requests",
		"werkzeug": "|werkzeug>=2.0,<3",
	}
	if diff := cmp.Diff(wantReqs, gotReqs); diff != "" {
		t.Fatalf("extracted requirements mismatch (-want +got):\n%s", diff)
	}

	without := annotatePackages(t, inv.Packages, nil)
	if diff := cmp.Diff([]string{"flask"}, packageNames(without)); diff != "" {
		t.Errorf("without resolver (-want +got):\n%s", diff)
	}

	with := annotatePackages(t, inv.Packages, map[string]struct{}{requirements.Name: {}})
	if diff := cmp.Diff([]string{"flask", "requests", "werkzeug"}, packageNames(with)); diff != "" {
		t.Errorf("with requirements resolver (-want +got):\n%s", diff)
	}
	for _, pkg := range with {
		if pkg.Name == "requests" || pkg.Name == "werkzeug" {
			if pkg.Version != "" {
				t.Errorf("%s version = %q, want empty until the enricher resolves it", pkg.Name, pkg.Version)
			}
		}
	}
}

func TestAnnotator_MavenParentVersionRegression(t *testing.T) {
	t.Parallel()

	const pom = `<project>
  <modelVersion>4.0.0</modelVersion>
  <parent>
    <groupId>org.springframework.boot</groupId>
    <artifactId>spring-boot-starter-parent</artifactId>
    <version>3.0.0</version>
  </parent>
  <groupId>x</groupId>
  <artifactId>y</artifactId>
  <version>1</version>
  <dependencies>
    <dependency>
      <groupId>org.springframework.boot</groupId>
      <artifactId>spring-boot-starter-web</artifactId>
    </dependency>
    <dependency>
      <groupId>junit</groupId>
      <artifactId>junit</artifactId>
      <version>4.12</version>
    </dependency>
  </dependencies>
</project>
`
	dir := t.TempDir()
	pomPath := filepath.Join(dir, "pom.xml")
	if err := os.WriteFile(pomPath, []byte(pom), 0o600); err != nil {
		t.Fatalf("WriteFile() error = %v", err)
	}
	reader, err := os.Open(pomPath)
	if err != nil {
		t.Fatalf("Open() error = %v", err)
	}
	t.Cleanup(func() { _ = reader.Close() })

	ex := pomxml.Extractor{}
	inv, err := ex.Extract(context.Background(), &filesystem.ScanInput{
		FS:     scalibrfs.DirFS(dir),
		Path:   "pom.xml",
		Reader: reader,
	})
	if err != nil {
		t.Fatalf("Extract() error = %v", err)
	}
	for _, pkg := range inv.Packages {
		pkg.Plugins = []string{pomxml.Name}
	}

	versions := map[string]string{}
	for _, pkg := range inv.Packages {
		versions[pkg.Name] = pkg.Version
	}
	wantVersions := map[string]string{
		"org.springframework.boot:spring-boot-starter-web": "",
		"junit:junit": "4.12",
	}
	if diff := cmp.Diff(wantVersions, versions); diff != "" {
		t.Fatalf("extracted pom versions mismatch (-want +got):\n%s", diff)
	}

	without := annotatePackages(t, inv.Packages, nil)
	if diff := cmp.Diff([]string{"junit:junit"}, packageNames(without)); diff != "" {
		t.Errorf("without resolver (-want +got):\n%s", diff)
	}

	with := annotatePackages(t, inv.Packages, map[string]struct{}{pomxml.Name: {}})
	if diff := cmp.Diff([]string{"junit:junit", "org.springframework.boot:spring-boot-starter-web"}, packageNames(with)); diff != "" {
		t.Errorf("with pom resolver (-want +got):\n%s", diff)
	}
}

func TestTransitiveResolverPlugins(t *testing.T) {
	t.Parallel()

	plugins := []plugin.Plugin{
		stubEnricher{name: "transitivedependency/requirements", required: []string{requirements.Name}},
		stubEnricher{name: "transitivedependency/pomxml", required: []string{pomxml.Name, ""}},
		stubEnricher{name: "vulnmatch/osvdev", required: []string{"not-a-resolver"}},
		stubPlugin{name: requirements.Name},
	}

	got := TransitiveResolverPlugins(plugins)
	want := map[string]struct{}{requirements.Name: {}, pomxml.Name: {}}
	if diff := cmp.Diff(want, got); diff != "" {
		t.Errorf("TransitiveResolverPlugins() mismatch (-want +got):\n%s", diff)
	}
}

func TestWrapTransitiveEnrichers(t *testing.T) {
	t.Parallel()

	resolveSome := func(inv *inventory.Inventory) error {
		for _, pkg := range inv.Packages {
			if pkg.Name == "flask" || pkg.Name == "requests" {
				pkg.Version = "1.2.3"
			}
		}

		return nil
	}
	resolutionFailed := errors.New("resolution failed")

	tests := []struct {
		name            string
		showAllPackages bool
		enrich          func(*inventory.Inventory) error
		wantErr         error
		wantNames       []string
		wantFiltered    []string
	}{
		{
			name:            "resolved_packages_stay_and_unresolved_are_dropped",
			showAllPackages: false,
			enrich:          resolveSome,
			wantNames:       []string{"flask", "left-pad", "org.springframework.boot:spring-boot-starter-web", "requests"},
		},
		{
			name:            "unresolved_packages_are_preserved_for_all_packages",
			showAllPackages: true,
			enrich:          resolveSome,
			wantNames:       []string{"flask", "left-pad", "org.springframework.boot:spring-boot-starter-web", "requests"},
			wantFiltered:    []string{"werkzeug"},
		},
		{
			name:            "resolution_error_still_drops_unresolved_packages",
			showAllPackages: true,
			enrich: func(*inventory.Inventory) error {
				return resolutionFailed
			},
			wantErr:      resolutionFailed,
			wantNames:    []string{"flask", "left-pad", "org.springframework.boot:spring-boot-starter-web"},
			wantFiltered: []string{"requests", "werkzeug"},
		},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			t.Parallel()

			inner := stubEnricher{
				name:     "transitivedependency/requirements",
				required: []string{requirements.Name},
				enrich:   tt.enrich,
			}
			other := stubEnricher{
				name:     "vulnmatch/osvdev",
				required: []string{requirements.Name},
			}
			annotator := NewAnnotator(nil, false, tt.showAllPackages, map[string]struct{}{requirements.Name: {}})
			plugins := WrapTransitiveEnrichers([]plugin.Plugin{inner, other}, annotator)
			if _, ok := plugins[0].(transitiveEnricher); !ok {
				t.Fatal("transitive enricher was not wrapped")
			}
			if _, ok := plugins[1].(transitiveEnricher); ok {
				t.Fatal("non-transitive enricher was wrapped")
			}

			inv := &inventory.Inventory{Packages: []*extractor.Package{
				{Name: "flask", Version: "2.0.1", PURLType: purl.TypePyPi, Plugins: []string{requirements.Name}},
				{Name: "requests", PURLType: purl.TypePyPi, Plugins: []string{requirements.Name}},
				{Name: "werkzeug", PURLType: purl.TypePyPi, Plugins: []string{requirements.Name}},
				{Name: "left-pad", PURLType: purl.TypeNPM},
				{Name: "org.springframework.boot:spring-boot-starter-web", PURLType: purl.TypeMaven, Plugins: []string{pomxml.Name}},
			}}

			en := plugins[0].(enricher.Enricher)
			err := en.Enrich(context.Background(), nil, inv)
			if !errors.Is(err, tt.wantErr) {
				t.Fatalf("Enrich() error = %v, want %v", err, tt.wantErr)
			}

			if diff := cmp.Diff(tt.wantNames, packageNames(inv.Packages)); diff != "" {
				t.Errorf("packages after enrich mismatch (-want +got):\n%s", diff)
			}
			if diff := cmp.Diff(tt.wantFiltered, packageNames(annotator.FilteredPackages()), cmpopts.EquateEmpty()); diff != "" {
				t.Errorf("filtered after enrich mismatch (-want +got):\n%s", diff)
			}
		})
	}
}

func annotatePackages(t *testing.T, pkgs []*extractor.Package, resolvers map[string]struct{}) []*extractor.Package {
	t.Helper()

	a := NewAnnotator(nil, false, false, resolvers)
	results := &inventory.Inventory{Packages: slices.Clone(pkgs)}
	if err := a.Annotate(context.Background(), nil, results); err != nil {
		t.Fatalf("Annotate() error = %v", err)
	}

	return results.Packages
}

func packageNames(pkgs []*extractor.Package) []string {
	names := make([]string, 0, len(pkgs))
	for _, pkg := range pkgs {
		names = append(names, pkg.Name)
	}
	slices.Sort(names)

	return names
}

type stubPlugin struct {
	name string
}

func (s stubPlugin) Name() string                     { return s.name }
func (stubPlugin) Version() int                       { return 0 }
func (stubPlugin) Requirements() *plugin.Capabilities { return &plugin.Capabilities{} }

type stubEnricher struct {
	stubPlugin

	required []string
	enrich   func(*inventory.Inventory) error
}

func (s stubEnricher) RequiredPlugins() []string { return s.required }

func (s stubEnricher) Enrich(_ context.Context, _ *enricher.ScanInput, inv *inventory.Inventory) error {
	if s.enrich == nil {
		return nil
	}

	return s.enrich(inv)
}
