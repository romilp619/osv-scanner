// Package filter provides an annotator that filters out unscannable, non-container-relevant,
// or ignored packages from the scan results before matching begins.
//
// Versionless packages that an enabled transitive dependency enricher resolves — unpinned and
// compound requirements.txt entries, and Maven dependencies that inherit a parent version — stay
// in the inventory until that enricher runs. Packages it leaves versionless are removed afterwards
// so an empty version is not treated as a match.
package filter

import (
	"cmp"
	"context"
	"fmt"
	"slices"
	"strings"
	"sync"

	scalibr "github.com/google/osv-scalibr"
	"github.com/google/osv-scalibr/annotator"
	"github.com/google/osv-scalibr/enricher"
	"github.com/google/osv-scalibr/enricher/vulnmatch/osvutil"
	"github.com/google/osv-scalibr/extractor"
	"github.com/google/osv-scalibr/extractor/filesystem/language/golang/gomod"
	"github.com/google/osv-scalibr/extractor/filesystem/language/golang/gowork"
	"github.com/google/osv-scalibr/inventory"
	"github.com/google/osv-scalibr/plugin"
	"github.com/google/osv-scanner/v2/internal/cmdlogger"
	"github.com/google/osv-scanner/v2/internal/config"
	"github.com/google/osv-scanner/v2/internal/imodels"
	"github.com/ossf/osv-schema/bindings/go/osvconstants"
)

const (
	// Name is the unique name of this annotator.
	Name = "osv-scanner/filter"
	// Version is the version of this annotator.
	Version = 0

	transitiveEnricherPrefix = "transitivedependency/"
	// fullCommitLength is the SHA length the OSV API accepts. Shorter commits stay unscannable.
	fullCommitLength = 40
)

// Annotator implements annotator.Annotator to filter packages.
type Annotator struct {
	mu                      sync.Mutex
	configManager           *config.Manager
	isContainerScan         bool
	showAllPackages         bool
	resolverPlugins         map[string]struct{}
	filteredPackages        []*extractor.Package
	preFilteredPackageCount int
}

var _ annotator.Annotator = (*Annotator)(nil)

// NewAnnotator returns a new Annotator.
// resolverPlugins is the set of extractor plugin names whose versionless packages an enabled
// transitive enricher will resolve. Nil leaves every versionless package unscannable.
func NewAnnotator(configManager *config.Manager, isContainerScan bool, showAllPackages bool, resolverPlugins map[string]struct{}) *Annotator {
	return &Annotator{
		configManager:   configManager,
		isContainerScan: isContainerScan,
		showAllPackages: showAllPackages,
		resolverPlugins: resolverPlugins,
	}
}

// Name returns the unique name of the annotator.
func (a *Annotator) Name() string {
	return Name
}

// Version returns the version of the annotator.
func (a *Annotator) Version() int {
	return Version
}

// Requirements returns the requirements of this annotator.
func (a *Annotator) Requirements() *plugin.Capabilities {
	return &plugin.Capabilities{}
}

// Annotate filters the package list inside the inventory.
func (a *Annotator) Annotate(_ context.Context, _ *annotator.ScanInput, results *inventory.Inventory) error {
	a.mu.Lock()
	defer a.mu.Unlock()

	a.preFilteredPackageCount += len(results.Packages)

	packageResults := make([]*extractor.Package, 0, len(results.Packages))
	var filteredPsr []*extractor.Package

	unscannableCount := 0
	nonContainerRelevantCount := 0
	ignoredCount := 0

	var warnings []string
	var infos []string

	sorted := results.Packages

	// ensure packages are ordered by their location, for a stable output
	slices.SortFunc(results.Packages, func(a, b *extractor.Package) int {
		return cmp.Compare(a.Location.PathOrEmpty(), b.Location.PathOrEmpty())
	})

	for _, psr := range sorted {
		parsedPkg := imodels.ParsePackage(psr)

		// 1. Filter Unscannable Packages
		isScannable := false
		switch {
		case !parsedPkg.Ecosystem.IsEmpty() && parsedPkg.Name != "" && parsedPkg.Version != "":
			isScannable = true
		case parsedPkg.Commit != "":
			isScannable = true
		}

		if !isScannable && !a.deferredForResolution(psr) {
			unscannableCount++
			if a.showAllPackages {
				filteredPsr = append(filteredPsr, psr)
			}

			continue
		}

		// Maven with name unknown or invalid ecosystem
		if (parsedPkg.Ecosystem.Ecosystem == osvconstants.EcosystemMaven && parsedPkg.Name == "unknown") ||
			(parsedPkg.Ecosystem.GetValidity() != nil && !parsedPkg.Ecosystem.IsEmpty()) {
			unscannableCount++
			if a.showAllPackages {
				filteredPsr = append(filteredPsr, psr)
			}

			continue
		}

		// Short commit hashes warning
		if parsedPkg.Commit != "" && len(parsedPkg.Commit) < fullCommitLength {
			warnings = append(warnings, fmt.Sprintf("Skipping %s: short commit hash %q cannot be queried; OSV API requires a full 40-character SHA.", parsedPkg.Name, parsedPkg.Commit))
			unscannableCount++
			if a.showAllPackages {
				filteredPsr = append(filteredPsr, psr)
			}

			continue
		}

		// 2. Filter Non-Container Relevant Packages
		if a.isContainerScan && parsedPkg.Name == "linux" {
			nonContainerRelevantCount++

			continue
		}

		// 3. Filter Ignored Packages according to config
		if a.configManager != nil {
			configToUse := a.configManager.Get(imodels.Location(psr))
			if ignoreLine := configToUse.FindIgnorePackageOverride(psr); ignoreLine != nil {
				ignoredCount++
				pkgString := fmt.Sprintf("%s/%s/%s", parsedPkg.Ecosystem.String(), parsedPkg.Name, parsedPkg.Version)
				reason := ignoreLine.Reason
				if reason == "" {
					reason = "(no reason given)"
				}
				infos = append(infos, fmt.Sprintf("Package %s has been filtered out because: %s", pkgString, reason))

				ignoreLine.MarkAsUsed()

				continue
			}
		}

		// 4. Filter or override the Go stdlib version according to config
		if !a.isContainerScan && a.configManager != nil && isGoStdlib(parsedPkg) {
			configToUse := a.configManager.Get(imodels.Location(psr))

			// The 'go' directive in go.mod specifies the minimum required language version,
			// not the actual toolchain version used to build/run, which can lead to false positives.
			// We still want to scan binary stdlib versions as they represent the actual toolchain used.
			if !configToUse.ScanGoModVersion &&
				(slices.Contains(psr.Plugins, gomod.Name) || slices.Contains(psr.Plugins, gowork.Name)) {
				continue
			}

			// this must happen before matching so that the advisories are for the overridden version
			if configToUse.GoVersionOverride != "" {
				psr.Version = configToUse.GoVersionOverride
			}
		}

		packageResults = append(packageResults, psr)
	}

	// Sort the logs before printing to ensure deterministic output in test snapshots
	// (as package extraction order can be non-deterministic).
	slices.Sort(warnings)
	for _, warn := range warnings {
		cmdlogger.Warnf("%s", warn)
	}

	slices.Sort(infos)
	for _, info := range infos {
		cmdlogger.Infof("%s", info)
	}

	if unscannableCount > 0 {
		cmdlogger.Infof("Filtered %d local/unscannable package/s from the scan.", unscannableCount)
	}
	if nonContainerRelevantCount > 0 {
		cmdlogger.Infof("Filtered %d non container relevant package/s from the scan.", nonContainerRelevantCount)
	}
	if ignoredCount > 0 {
		cmdlogger.Infof("Filtered %d ignored package/s from the scan.", ignoredCount)
	}

	slices.SortFunc(packageResults, scalibr.CmpPackages)
	a.filteredPackages = append(a.filteredPackages, filteredPsr...)
	results.Packages = packageResults

	return nil
}

func isGoStdlib(pkg osvutil.NormalizedPackage) bool {
	return pkg.Name == "stdlib" && pkg.Ecosystem.Ecosystem == osvconstants.EcosystemGo
}

// deferredForResolution reports whether an enabled transitive enricher needs this versionless
// package in order to resolve it. Packages with a commit are matched on that commit instead.
func (a *Annotator) deferredForResolution(pkg *extractor.Package) bool {
	if a == nil || pkg == nil || pkg.Version != "" || pkg.Name == "" || len(a.resolverPlugins) == 0 {
		return false
	}
	if pkg.SourceCode != nil && pkg.SourceCode.Commit != "" {
		return false
	}

	return pluginsOverlap(pkg.Plugins, a.resolverPlugins)
}

// TransitiveResolverPlugins returns extractor plugin names required by enabled transitive
// dependency enrichers. Versionless packages from those extractors are resolved later.
func TransitiveResolverPlugins(plugins []plugin.Plugin) map[string]struct{} {
	names := make(map[string]struct{})
	for _, p := range plugins {
		en, ok := p.(enricher.Enricher)
		if !ok || !strings.HasPrefix(en.Name(), transitiveEnricherPrefix) {
			continue
		}
		for _, req := range en.RequiredPlugins() {
			if req != "" {
				names[req] = struct{}{}
			}
		}
	}

	return names
}

// transitiveEnricher lets a transitive dependency enricher resolve versionless packages, then
// removes any it left unresolved so vulnerability matching does not see an empty version.
type transitiveEnricher struct {
	enricher.Enricher

	annotator *Annotator
}

func (e transitiveEnricher) Enrich(ctx context.Context, input *enricher.ScanInput, inv *inventory.Inventory) error {
	err := e.Enricher.Enrich(ctx, input, inv)
	e.annotator.DropUnresolved(inv, e.RequiredPlugins())

	return err
}

// WrapTransitiveEnrichers wraps enabled transitive dependency enrichers so packages they do not
// resolve are filtered before vulnerability matching.
func WrapTransitiveEnrichers(plugins []plugin.Plugin, filterAnnotator *Annotator) []plugin.Plugin {
	if len(plugins) == 0 || filterAnnotator == nil {
		return plugins
	}

	wrapped := make([]plugin.Plugin, len(plugins))
	for i, p := range plugins {
		en, ok := p.(enricher.Enricher)
		if ok && strings.HasPrefix(en.Name(), transitiveEnricherPrefix) {
			wrapped[i] = transitiveEnricher{Enricher: en, annotator: filterAnnotator}

			continue
		}
		wrapped[i] = p
	}

	return wrapped
}

// DropUnresolved removes packages from inv that extractorPlugins was supposed to resolve and that
// still have no version. With --all-packages they are preserved for the final output.
func (a *Annotator) DropUnresolved(inv *inventory.Inventory, extractorPlugins []string) {
	if a == nil || inv == nil || len(extractorPlugins) == 0 || len(inv.Packages) == 0 {
		return
	}

	extractors := make(map[string]struct{}, len(extractorPlugins))
	for _, name := range extractorPlugins {
		if name != "" {
			extractors[name] = struct{}{}
		}
	}
	if len(extractors) == 0 {
		return
	}

	kept := make([]*extractor.Package, 0, len(inv.Packages))
	var dropped []*extractor.Package
	for _, pkg := range inv.Packages {
		if versionlessForExtractor(pkg, extractors) {
			dropped = append(dropped, pkg)

			continue
		}
		kept = append(kept, pkg)
	}
	if len(dropped) == 0 {
		return
	}

	a.mu.Lock()
	defer a.mu.Unlock()

	if a.showAllPackages {
		a.filteredPackages = append(a.filteredPackages, dropped...)
	}
	inv.Packages = kept
	cmdlogger.Infof("Filtered %d local/unscannable package/s from the scan.", len(dropped))
}

func versionlessForExtractor(pkg *extractor.Package, extractors map[string]struct{}) bool {
	if pkg == nil || pkg.Version != "" || pkg.Name == "" {
		return false
	}
	if pkg.SourceCode != nil && len(pkg.SourceCode.Commit) >= fullCommitLength {
		return false
	}

	return pluginsOverlap(pkg.Plugins, extractors)
}

func pluginsOverlap(plugins []string, want map[string]struct{}) bool {
	for _, name := range plugins {
		if _, ok := want[name]; ok {
			return true
		}
	}

	return false
}

// FilteredPackages returns the list of packages filtered out that should be preserved.
func (a *Annotator) FilteredPackages() []*extractor.Package {
	a.mu.Lock()
	defer a.mu.Unlock()

	return a.filteredPackages
}

// PreFilteredPackageCount returns the number of packages found before filtering.
func (a *Annotator) PreFilteredPackageCount() int {
	a.mu.Lock()
	defer a.mu.Unlock()

	return a.preFilteredPackageCount
}
