import networkx as nx

from schemas.threat_graph import ThreatMapping


def build_threat_graph(mappings: list[ThreatMapping]) -> nx.DiGraph:
    """Builds a directed graph: evidence -> technique, with provenance
    (STIX source URL, rationale) stored as edge attributes."""
    graph = nx.DiGraph()

    for mapping in mappings:
        technique_node = mapping.technique_id
        graph.add_node(
            technique_node,
            node_type="technique",
            name=mapping.technique_name,
            tactics=mapping.tactics,
            stix_source_url=mapping.stix_source_url,
        )

        for evidence_id in mapping.supporting_evidence_ids:
            graph.add_node(evidence_id, node_type="evidence")
            graph.add_edge(
                evidence_id,
                technique_node,
                relationship="supports",
                rationale=mapping.rationale,
                stix_source_url=mapping.stix_source_url,
            )

    return graph


def graph_to_dict(graph: nx.DiGraph) -> dict:
    """Serializes a NetworkX graph into a plain JSON-friendly dict of
    nodes and edges, for API responses."""
    return nx.node_link_data(graph, edges="edges")
