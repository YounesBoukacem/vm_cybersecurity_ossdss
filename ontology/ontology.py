"""
ontology.py
===========
Defines the VM Placement Cybersecurity Knowledge Graph ontology (vmkg:).

Strategy:
  - Load three reference ontologies locally (DevOpsInfra server, data-center, NORIA-O).
  - Declare the vmkg: namespace.
  - Add only the *extension* classes and properties that the reference ontologies
    do not already provide.
  - Serialize the combined ontology to ontology.ttl for use in WebVOWL / Graffoo.

Reference namespaces reused (read-only, not redefined here):
  devopsserv:  http://w3id.org/devops-infra/server#
  devopsdc:    http://w3id.org/devops-infra/data-center#
  noria:       https://w3id.org/noria/ontology/
  uco:         https://unifiedcyberontology.org/ontology/uco/  (selected terms)

Usage:
  python ontology.py
  → writes ontology/ontology.ttl
"""

import pathlib
import urllib.request

from rdflib import (
    Graph, ConjunctiveGraph, Namespace, URIRef, Literal,
    RDF, RDFS, OWL, XSD
)
from rdflib.namespace import SKOS

# =============================================================================
# 0.  Paths
# =============================================================================

ROOT        = pathlib.Path(__file__).parent
REFS_DIR    = ROOT / "ontology" / "references"
OUTPUT_FILE = ROOT / "ontology" / "ontology.ttl"

REFS_DIR.mkdir(parents=True, exist_ok=True)
OUTPUT_FILE.parent.mkdir(parents=True, exist_ok=True)

# =============================================================================
# 1.  Reference ontology URLs  (cached locally on first run)
# =============================================================================

REFERENCE_ONTOLOGIES = {
    "devops_server.ttl":      "https://oeg-upm.github.io/devops-infra/ontology/server/ontology.ttl",
    "devops_datacenter.ttl":  "https://oeg-upm.github.io/devops-infra/ontology/data-center/ontology.ttl",
    "noria.ttl":              "https://w3id.org/noria/ontology/",
}


def fetch_references() -> None:
    """Download reference ontologies if not already cached."""
    for filename, url in REFERENCE_ONTOLOGIES.items():
        dest = REFS_DIR / filename
        if not dest.exists():
            print(f"  Fetching {url} …")
            try:
                urllib.request.urlretrieve(url, dest)
                print(f"  Saved → {dest}")
            except Exception as exc:
                print(f"  WARNING: could not fetch {url}: {exc}")
                print(f"  Place the file manually at {dest} to continue.")
        else:
            print(f"  Using cached {dest}")


def load_references(g: Graph) -> None:
    """Parse all locally cached reference ontologies into g."""
    for filename in REFERENCE_ONTOLOGIES:
        path = REFS_DIR / filename
        if path.exists():
            fmt = "turtle" if filename.endswith(".ttl") else "xml"
            try:
                g.parse(str(path), format=fmt)
                print(f"  Loaded {filename}")
            except Exception as exc:
                print(f"  WARNING: could not parse {filename}: {exc}")

# =============================================================================
# 2.  Namespace declarations
# =============================================================================

# --- Reference namespaces (for cross-referencing, not redefined) ---
DEVOPS_SERV = Namespace("http://w3id.org/devops-infra/server#")
DEVOPS_DC   = Namespace("http://w3id.org/devops-infra/data-center#")
DEVOPS_CORE = Namespace("http://w3id.org/devops-infra/core#")
NORIA       = Namespace("https://w3id.org/noria/ontology/")
UCO_OBS     = Namespace("https://unifiedcyberontology.org/ontology/uco/observable#")
UCO_VULN    = Namespace("https://unifiedcyberontology.org/ontology/uco/vulnerability#")

# --- Your extension namespace ---
VMKG        = Namespace("https://w3id.org/vmkg/ontology/")

# =============================================================================
# 3.  Helper to add a triple only if not already present
# =============================================================================

def add(g: Graph, s, p, o) -> None:
    """Add triple (s, p, o) to g."""
    g.add((s, p, o))

# =============================================================================
# 4.  Build the extension ontology
# =============================================================================

def build_ontology() -> Graph:
    g = Graph()

    # ── Bind prefixes for clean Turtle output ────────────────────────────────
    g.bind("vmkg",        VMKG)
    g.bind("devopsserv",  DEVOPS_SERV)
    g.bind("devopsdc",    DEVOPS_DC)
    g.bind("devopscore",  DEVOPS_CORE)
    g.bind("noria",       NORIA)
    g.bind("uco-obs",     UCO_OBS)
    g.bind("uco-vuln",    UCO_VULN)
    g.bind("owl",         OWL)
    g.bind("rdf",         RDF)
    g.bind("rdfs",        RDFS)
    g.bind("xsd",         XSD)
    g.bind("skos",        SKOS)

    # ── Ontology metadata ─────────────────────────────────────────────────────
    ont = VMKG[""]
    add(g, ont, RDF.type,             OWL.Ontology)
    add(g, ont, RDFS.label,           Literal("VM Placement Cybersecurity KG Ontology", lang="en"))
    add(g, ont, RDFS.comment,         Literal(
        "Extension ontology for VM placement optimisation and cybersecurity operations "
        "(Moving Target Defense, Quarantine). Reuses DevOpsInfra and NORIA-O.", lang="en"))
    add(g, ont, OWL.versionInfo,      Literal("0.1"))
    add(g, ont, OWL.imports,          URIRef("http://w3id.org/devops-infra/server"))
    add(g, ont, OWL.imports,          URIRef("http://w3id.org/devops-infra/data-center"))
    add(g, ont, OWL.imports,          URIRef("https://w3id.org/noria/ontology/"))

    # =========================================================================
    # BLOCK A — Infrastructure extensions
    # =========================================================================
    # These extend DevOpsInfra concepts that are already available:
    #   devopsserv:PhysicalServer, devopsdc:DataCenter, devopsserv:VirtualServer
    # We only add what is missing.

    # ── A1.  OperatingSystem as a proper class ────────────────────────────────
    # devopsserv:operatingSystem is currently a plain string literal.
    # We promote it to a class so CVEs can be linked to OS instances.
    OS = VMKG.OperatingSystem
    add(g, OS, RDF.type,        OWL.Class)
    add(g, OS, RDFS.label,      Literal("OperatingSystem", lang="en"))
    add(g, OS, RDFS.comment,    Literal(
        "An operating system installed on a server. "
        "Modelled as a class (rather than a literal) so that CVE vulnerabilities "
        "can be linked directly to OS instances.", lang="en"))
    # Datatype properties for OS identification
    osName = VMKG.osName
    add(g, osName, RDF.type,        OWL.DatatypeProperty)
    add(g, osName, RDFS.domain,     OS)
    add(g, osName, RDFS.range,      XSD.string)
    add(g, osName, RDFS.label,      Literal("osName", lang="en"))
    add(g, osName, RDFS.comment,    Literal("Common name of the OS (e.g. 'Ubuntu 22.04', 'Windows Server 2019').", lang="en"))

    osVersion = VMKG.osVersion
    add(g, osVersion, RDF.type,     OWL.DatatypeProperty)
    add(g, osVersion, RDFS.domain,  OS)
    add(g, osVersion, RDFS.range,   XSD.string)
    add(g, osVersion, RDFS.label,   Literal("osVersion", lang="en"))

    # Link PhysicalServer → OperatingSystem (replaces the string literal property)
    runsOS = VMKG.runsOS
    add(g, runsOS, RDF.type,        OWL.ObjectProperty)
    add(g, runsOS, RDFS.domain,     DEVOPS_SERV.PhysicalServer)
    add(g, runsOS, RDFS.range,      OS)
    add(g, runsOS, RDFS.label,      Literal("runsOS", lang="en"))
    add(g, runsOS, RDFS.comment,    Literal(
        "Links a PhysicalServer to its OperatingSystem instance. "
        "Supersedes devopsserv:operatingSystem (string literal) for this project.", lang="en"))

    # ── A2.  NetworkLink with latency and bandwidth ───────────────────────────
    # DevOpsInfra network ontology covers IP/DNS/firewalls but not L3 metrics.
    NL = VMKG.NetworkLink
    add(g, NL, RDF.type,        OWL.Class)
    add(g, NL, RDFS.label,      Literal("NetworkLink", lang="en"))
    add(g, NL, RDFS.comment,    Literal(
        "A logical or physical network link interconnecting two DataCenters or servers, "
        "characterised by latency and bandwidth metrics.", lang="en"))
    add(g, NL, RDFS.subClassOf, NORIA.StructuralElement)

    linkSource = VMKG.linkSource
    add(g, linkSource, RDF.type,        OWL.ObjectProperty)
    add(g, linkSource, RDFS.domain,     NL)
    add(g, linkSource, RDFS.range,      DEVOPS_DC.DataCenter)
    add(g, linkSource, RDFS.label,      Literal("linkSource", lang="en"))

    linkTarget = VMKG.linkTarget
    add(g, linkTarget, RDF.type,        OWL.ObjectProperty)
    add(g, linkTarget, RDFS.domain,     NL)
    add(g, linkTarget, RDFS.range,      DEVOPS_DC.DataCenter)
    add(g, linkTarget, RDFS.label,      Literal("linkTarget", lang="en"))

    latency = VMKG.latencyMs
    add(g, latency, RDF.type,       OWL.DatatypeProperty)
    add(g, latency, RDFS.domain,    NL)
    add(g, latency, RDFS.range,     XSD.float)
    add(g, latency, RDFS.label,     Literal("latencyMs", lang="en"))
    add(g, latency, RDFS.comment,   Literal("Round-trip latency in milliseconds.", lang="en"))

    bandwidth = VMKG.bandwidthMbps
    add(g, bandwidth, RDF.type,     OWL.DatatypeProperty)
    add(g, bandwidth, RDFS.domain,  NL)
    add(g, bandwidth, RDFS.range,   XSD.float)
    add(g, bandwidth, RDFS.label,   Literal("bandwidthMbps", lang="en"))
    add(g, bandwidth, RDFS.comment, Literal("Available bandwidth in Mbps.", lang="en"))

    # =========================================================================
    # BLOCK B — VM extensions
    # =========================================================================

    # ── B1.  VirtualNetworkFunction ───────────────────────────────────────────
    # devopsserv:VirtualServer exists but has no VNF / security-function concept.
    VNF = VMKG.VirtualNetworkFunction
    add(g, VNF, RDF.type,           OWL.Class)
    add(g, VNF, RDFS.label,         Literal("VirtualNetworkFunction", lang="en"))
    add(g, VNF, RDFS.comment,       Literal(
        "A Virtual Machine implementing a specific network or security function "
        "(e.g. firewall, IDS, load balancer). "
        "Subclass of devopsserv:VirtualServer.", lang="en"))
    add(g, VNF, RDFS.subClassOf,    DEVOPS_SERV.VirtualServer)

    # ── B2.  Service class (S1 / S2 / S3) ────────────────────────────────────
    # No service-class concept exists in any reference ontology.
    serviceClass = VMKG.serviceClass
    add(g, serviceClass, RDF.type,      OWL.DatatypeProperty)
    add(g, serviceClass, RDFS.domain,   DEVOPS_SERV.VirtualServer)
    add(g, serviceClass, RDFS.range,    XSD.string)
    add(g, serviceClass, RDFS.label,    Literal("serviceClass", lang="en"))
    add(g, serviceClass, RDFS.comment,  Literal(
        "Class of service of the VM: one of S1 (critical), S2 (standard), S3 (best-effort).", lang="en"))

    # Constraint: exactly one service class per VM
    # (owl:Restriction blank-node pattern)
    sc_restriction = VMKG["_sc_restriction"]
    add(g, sc_restriction, RDF.type,              OWL.Restriction)
    add(g, sc_restriction, OWL.onProperty,        serviceClass)
    add(g, sc_restriction, OWL.cardinality,       Literal(1, datatype=XSD.nonNegativeInteger))
    add(g, DEVOPS_SERV.VirtualServer, RDFS.subClassOf, sc_restriction)

    # ── B3.  Placement (reified VM → Server assignment) ───────────────────────
    # devopsserv:hostedIn is a direct link with no temporality or scenario support.
    # We reify it so we can attach timestamps and scenario references.
    Placement = VMKG.Placement
    add(g, Placement, RDF.type,        OWL.Class)
    add(g, Placement, RDFS.label,      Literal("Placement", lang="en"))
    add(g, Placement, RDFS.comment,    Literal(
        "A reified assignment of a VirtualServer to a PhysicalServer at a given point in time, "
        "within a given PlacementScenario. Captures the result of a VM placement OR algorithm run.", lang="en"))
    add(g, Placement, RDFS.subClassOf, NORIA.ProceduralElement)

    placesVM = VMKG.placesVM
    add(g, placesVM, RDF.type,      OWL.ObjectProperty)
    add(g, placesVM, RDFS.domain,   Placement)
    add(g, placesVM, RDFS.range,    DEVOPS_SERV.VirtualServer)
    add(g, placesVM, RDFS.label,    Literal("placesVM", lang="en"))
    add(g, placesVM, RDF.type,      OWL.FunctionalProperty)   # each Placement has exactly one VM

    onServer = VMKG.onServer
    add(g, onServer, RDF.type,      OWL.ObjectProperty)
    add(g, onServer, RDFS.domain,   Placement)
    add(g, onServer, RDFS.range,    DEVOPS_SERV.PhysicalServer)
    add(g, onServer, RDFS.label,    Literal("onServer", lang="en"))
    add(g, onServer, RDF.type,      OWL.FunctionalProperty)

    placementTimestamp = VMKG.placementTimestamp
    add(g, placementTimestamp, RDF.type,    OWL.DatatypeProperty)
    add(g, placementTimestamp, RDFS.domain, Placement)
    add(g, placementTimestamp, RDFS.range,  XSD.dateTime)
    add(g, placementTimestamp, RDFS.label,  Literal("placementTimestamp", lang="en"))

    inScenario = VMKG.inScenario
    add(g, inScenario, RDF.type,    OWL.ObjectProperty)
    add(g, inScenario, RDFS.domain, Placement)
    add(g, inScenario, RDFS.range,  VMKG.PlacementScenario)
    add(g, inScenario, RDFS.label,  Literal("inScenario", lang="en"))

    # ── B4.  PlacementScenario (what-if grouping) ─────────────────────────────
    Scenario = VMKG.PlacementScenario
    add(g, Scenario, RDF.type,      OWL.Class)
    add(g, Scenario, RDFS.label,    Literal("PlacementScenario", lang="en"))
    add(g, Scenario, RDFS.comment,  Literal(
        "A named scenario grouping a set of Placement instances. "
        "Enables what-if comparison between the nominal placement and variants "
        "(e.g. anti-affinity, splitting, MTD).", lang="en"))

    scenarioLabel = VMKG.scenarioLabel
    add(g, scenarioLabel, RDF.type,     OWL.DatatypeProperty)
    add(g, scenarioLabel, RDFS.domain,  Scenario)
    add(g, scenarioLabel, RDFS.range,   XSD.string)
    add(g, scenarioLabel, RDFS.label,   Literal("scenarioLabel", lang="en"))

    scenarioObjectiveValue = VMKG.scenarioObjectiveValue
    add(g, scenarioObjectiveValue, RDF.type,    OWL.DatatypeProperty)
    add(g, scenarioObjectiveValue, RDFS.domain, Scenario)
    add(g, scenarioObjectiveValue, RDFS.range,  XSD.float)
    add(g, scenarioObjectiveValue, RDFS.label,  Literal("scenarioObjectiveValue", lang="en"))
    add(g, scenarioObjectiveValue, RDFS.comment,Literal(
        "The objective value (e.g. number of servers used) returned by the OR algorithm.", lang="en"))

    # ── B5.  AntiAffinityRule ─────────────────────────────────────────────────
    AARule = VMKG.AntiAffinityRule
    add(g, AARule, RDF.type,        OWL.Class)
    add(g, AARule, RDFS.label,      Literal("AntiAffinityRule", lang="en"))
    add(g, AARule, RDFS.comment,    Literal(
        "A constraint specifying that a set of VMs must not share the same PhysicalServer "
        "(Variant 1: anti-affinity / redundancy).", lang="en"))

    hasAntiAffinityMember = VMKG.hasAntiAffinityMember
    add(g, hasAntiAffinityMember, RDF.type,     OWL.ObjectProperty)
    add(g, hasAntiAffinityMember, RDFS.domain,  AARule)
    add(g, hasAntiAffinityMember, RDFS.range,   DEVOPS_SERV.VirtualServer)
    add(g, hasAntiAffinityMember, RDFS.label,   Literal("hasAntiAffinityMember", lang="en"))
    add(g, hasAntiAffinityMember, RDFS.comment, Literal(
        "Links an AntiAffinityRule to one of the VMs participating in the rule.", lang="en"))

    antiAffinityRuleType = VMKG.antiAffinityRuleType
    add(g, antiAffinityRuleType, RDF.type,      OWL.DatatypeProperty)
    add(g, antiAffinityRuleType, RDFS.domain,   AARule)
    add(g, antiAffinityRuleType, RDFS.range,    XSD.string)
    add(g, antiAffinityRuleType, RDFS.label,    Literal("antiAffinityRuleType", lang="en"))
    add(g, antiAffinityRuleType, RDFS.comment,  Literal(
        "Type of anti-affinity constraint: 'hard' (must not share) or 'soft' (prefer not to share).", lang="en"))

    # =========================================================================
    # BLOCK C — Security extensions
    # =========================================================================

    # ── C1.  CVE / Vulnerability ──────────────────────────────────────────────
    # UCO provides uco-vuln:Vulnerability. We subclass it to add CVSS score
    # and the link to the affected OS.
    CVE = VMKG.CVE
    add(g, CVE, RDF.type,           OWL.Class)
    add(g, CVE, RDFS.label,         Literal("CVE", lang="en"))
    add(g, CVE, RDFS.comment,       Literal(
        "A Common Vulnerabilities and Exposures entry, annotated with a CVSS risk score "
        "and linked to the OperatingSystem(s) it affects.", lang="en"))
    # Align with UCO if available
    add(g, CVE, RDFS.subClassOf,    UCO_VULN.Vulnerability)

    cveId = VMKG.cveId
    add(g, cveId, RDF.type,         OWL.DatatypeProperty)
    add(g, cveId, RDFS.domain,      CVE)
    add(g, cveId, RDFS.range,       XSD.string)
    add(g, cveId, RDFS.label,       Literal("cveId", lang="en"))
    add(g, cveId, RDFS.comment,     Literal("The official CVE identifier, e.g. 'CVE-2024-1234'.", lang="en"))
    add(g, cveId, RDF.type,         OWL.FunctionalProperty)

    cvssScore = VMKG.cvssScore
    add(g, cvssScore, RDF.type,     OWL.DatatypeProperty)
    add(g, cvssScore, RDFS.domain,  CVE)
    add(g, cvssScore, RDFS.range,   XSD.float)
    add(g, cvssScore, RDFS.label,   Literal("cvssScore", lang="en"))
    add(g, cvssScore, RDFS.comment, Literal("CVSS v3 base score (0.0 – 10.0).", lang="en"))

    affectsOS = VMKG.affectsOS
    add(g, affectsOS, RDF.type,     OWL.ObjectProperty)
    add(g, affectsOS, RDFS.domain,  CVE)
    add(g, affectsOS, RDFS.range,   OS)
    add(g, affectsOS, RDFS.label,   Literal("affectsOS", lang="en"))

    hasVulnerability = VMKG.hasVulnerability
    add(g, hasVulnerability, RDF.type,      OWL.ObjectProperty)
    add(g, hasVulnerability, OWL.inverseOf, affectsOS)
    add(g, hasVulnerability, RDFS.domain,   OS)
    add(g, hasVulnerability, RDFS.range,    CVE)
    add(g, hasVulnerability, RDFS.label,    Literal("hasVulnerability", lang="en"))
    add(g, hasVulnerability, RDFS.comment,  Literal(
        "Links an OperatingSystem to the CVEs that affect it. "
        "Inverse of vmkg:affectsOS.", lang="en"))

    # ── C2.  MigrationPlan (Variant 3 – Moving Target Defense) ───────────────
    MigPlan = VMKG.MigrationPlan
    add(g, MigPlan, RDF.type,           OWL.Class)
    add(g, MigPlan, RDFS.label,         Literal("MigrationPlan", lang="en"))
    add(g, MigPlan, RDFS.comment,       Literal(
        "A computed plan for migrating a set of VMs from a source Placement (Pt) "
        "to a target Placement (Pt+1), maximising the Hamming distance between them "
        "subject to a memory migration budget (Moving Target Defense, Variant 3).", lang="en"))
    add(g, MigPlan, RDFS.subClassOf,    NORIA.ProceduralElement)

    sourcePlacement = VMKG.sourcePlacement
    add(g, sourcePlacement, RDF.type,       OWL.ObjectProperty)
    add(g, sourcePlacement, RDFS.domain,    MigPlan)
    add(g, sourcePlacement, RDFS.range,     VMKG.PlacementScenario)
    add(g, sourcePlacement, RDFS.label,     Literal("sourcePlacement", lang="en"))
    add(g, sourcePlacement, RDF.type,       OWL.FunctionalProperty)

    targetPlacement = VMKG.targetPlacement
    add(g, targetPlacement, RDF.type,       OWL.ObjectProperty)
    add(g, targetPlacement, RDFS.domain,    MigPlan)
    add(g, targetPlacement, RDFS.range,     VMKG.PlacementScenario)
    add(g, targetPlacement, RDFS.label,     Literal("targetPlacement", lang="en"))
    add(g, targetPlacement, RDF.type,       OWL.FunctionalProperty)

    hammingDistance = VMKG.hammingDistance
    add(g, hammingDistance, RDF.type,       OWL.DatatypeProperty)
    add(g, hammingDistance, RDFS.domain,    MigPlan)
    add(g, hammingDistance, RDFS.range,     XSD.integer)
    add(g, hammingDistance, RDFS.label,     Literal("hammingDistance", lang="en"))
    add(g, hammingDistance, RDFS.comment,   Literal(
        "Number of VMs that change their host server between Pt and Pt+1.", lang="en"))

    migrationBudgetGB = VMKG.migrationBudgetGB
    add(g, migrationBudgetGB, RDF.type,     OWL.DatatypeProperty)
    add(g, migrationBudgetGB, RDFS.domain,  MigPlan)
    add(g, migrationBudgetGB, RDFS.range,   XSD.float)
    add(g, migrationBudgetGB, RDFS.label,   Literal("migrationBudgetGB", lang="en"))
    add(g, migrationBudgetGB, RDFS.comment, Literal(
        "Total memory (GB) of VMs that may be migrated, constrained by available network bandwidth.", lang="en"))

    # ── C3.  QuarantineEvent (Variant 4 – IDS-triggered evacuation) ──────────
    QEvent = VMKG.QuarantineEvent
    add(g, QEvent, RDF.type,           OWL.Class)
    add(g, QEvent, RDFS.label,         Literal("QuarantineEvent", lang="en"))
    add(g, QEvent, RDFS.comment,       Literal(
        "An event triggered when an IDS flags a server as potentially compromised. "
        "Requires immediate evacuation of all Critical VMs from that server. "
        "Subclass of noria:DynamicElement.", lang="en"))
    add(g, QEvent, RDFS.subClassOf,    NORIA.DynamicElement)

    compromisedServer = VMKG.compromisedServer
    add(g, compromisedServer, RDF.type,     OWL.ObjectProperty)
    add(g, compromisedServer, RDFS.domain,  QEvent)
    add(g, compromisedServer, RDFS.range,   DEVOPS_SERV.PhysicalServer)
    add(g, compromisedServer, RDFS.label,   Literal("compromisedServer", lang="en"))
    add(g, compromisedServer, RDFS.comment, Literal(
        "The PhysicalServer flagged by the IDS as compromised.", lang="en"))
    add(g, compromisedServer, RDF.type,     OWL.FunctionalProperty)

    evacuationMakespan = VMKG.evacuationMakespan
    add(g, evacuationMakespan, RDF.type,    OWL.DatatypeProperty)
    add(g, evacuationMakespan, RDFS.domain, QEvent)
    add(g, evacuationMakespan, RDFS.range,  XSD.float)
    add(g, evacuationMakespan, RDFS.label,  Literal("evacuationMakespan", lang="en"))
    add(g, evacuationMakespan, RDFS.comment,Literal(
        "Total time (seconds) to complete the evacuation of Critical VMs, "
        "computed by the Quarantine OR algorithm.", lang="en"))

    triggeredBy = VMKG.triggeredBy
    add(g, triggeredBy, RDF.type,       OWL.DatatypeProperty)
    add(g, triggeredBy, RDFS.domain,    QEvent)
    add(g, triggeredBy, RDFS.range,     XSD.string)
    add(g, triggeredBy, RDFS.label,     Literal("triggeredBy", lang="en"))
    add(g, triggeredBy, RDFS.comment,   Literal(
        "Identifier of the IDS alert or rule that triggered this quarantine event.", lang="en"))

    # ── C4.  CriticalVM (inferred class via OWL restriction) ─────────────────
    # A VM is Critical if its serviceClass = "S1".
    # We declare this as a named class with an equivalentClass restriction so that
    # an OWL reasoner (e.g. HermiT via OWLReady2) can classify S1 VMs automatically.
    CriticalVM = VMKG.CriticalVM
    add(g, CriticalVM, RDF.type,        OWL.Class)
    add(g, CriticalVM, RDFS.label,      Literal("CriticalVM", lang="en"))
    add(g, CriticalVM, RDFS.comment,    Literal(
        "A VirtualServer whose serviceClass is 'S1'. "
        "Inferred automatically by the OWL reasoner via equivalentClass restriction — "
        "no need to assert rdf:type vmkg:CriticalVM manually.", lang="en"))
    add(g, CriticalVM, RDFS.subClassOf, DEVOPS_SERV.VirtualServer)

    # equivalentClass: VirtualServer AND (serviceClass value "S1")
    s1_restriction = VMKG["_s1_restriction"]
    add(g, s1_restriction, RDF.type,            OWL.Restriction)
    add(g, s1_restriction, OWL.onProperty,      serviceClass)
    add(g, s1_restriction, OWL.hasValue,        Literal("S1"))

    s1_intersection = VMKG["_s1_intersection"]
    add(g, s1_intersection, RDF.type,           OWL.Class)
    add(g, s1_intersection, OWL.intersectionOf, _list(g, [DEVOPS_SERV.VirtualServer, s1_restriction]))
    add(g, CriticalVM, OWL.equivalentClass,     s1_intersection)

    # ── C5.  HighRiskServer (inferred via property chain) ────────────────────
    # A PhysicalServer is HighRisk if it runs an OS that has a CVE with cvssScore >= 7.
    # Full automated inference of this requires SWRL rules (beyond OWL 2).
    # We declare the class here; the reasoning/infer.py script will materialise
    # instances using a SPARQL CONSTRUCT query as a pragmatic approximation.
    HighRiskServer = VMKG.HighRiskServer
    add(g, HighRiskServer, RDF.type,        OWL.Class)
    add(g, HighRiskServer, RDFS.label,      Literal("HighRiskServer", lang="en"))
    add(g, HighRiskServer, RDFS.comment,    Literal(
        "A PhysicalServer running an OS with at least one CVE whose cvssScore >= 7.0. "
        "Instances are materialised by a SPARQL CONSTRUCT query in reasoning/infer.py "
        "(full automated inference requires SWRL, beyond OWL 2 DL).", lang="en"))
    add(g, HighRiskServer, RDFS.subClassOf, DEVOPS_SERV.PhysicalServer)

    return g


# =============================================================================
# 5.  RDF list helper (needed for owl:intersectionOf / owl:unionOf)
# =============================================================================

def _list(g: Graph, items: list) -> URIRef:
    """
    Encode a Python list as an RDF list in graph g.
    Returns the head blank node (or rdf:nil for empty list).
    """
    from rdflib import BNode
    if not items:
        return RDF.nil
    head = BNode()
    g.add((head, RDF.first, items[0]))
    g.add((head, RDF.rest,  _list(g, items[1:])))
    return head


# =============================================================================
# 6.  Main
# =============================================================================

def main():
    print("── Step 1: Fetching reference ontologies ────────────────────────────")
    fetch_references()

    print("\n── Step 2: Building extension ontology ──────────────────────────────")
    g = build_ontology()

    print("\n── Step 3: Loading reference ontologies into combined graph ──────────")
    load_references(g)

    print(f"\n── Step 4: Serializing to {OUTPUT_FILE} ─────────")
    g.serialize(destination=str(OUTPUT_FILE), format="turtle")
    print(f"  Done — {len(g)} triples written.")
    print(f"\n  Upload {OUTPUT_FILE} to https://service.tib.eu/webvowl/ for a visual diagram.")
    print("  Or use Chowlk / Graffoo notation in draw.io for the report figures.")


if __name__ == "__main__":
    main()
