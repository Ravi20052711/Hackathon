"""
=============================================================
SERVICE - Graph Analyzer
=============================================================
Uses NetworkX to build and analyze the threat infrastructure
graph. Detects communities, calculates centrality, and
formats data for Cytoscape.js visualization.
=============================================================
"""

import networkx as nx
from typing import List, Dict, Any
import logging

logger = logging.getLogger(__name__)


class GraphAnalyzer:
    """Builds and analyzes the IOC relationship graph."""

    def __init__(self):
        # Build a sample threat graph with demo data
        # In production, this would load from Neo4j or Supabase
        self.graph = self._build_demo_graph()

    def _build_demo_graph(self) -> nx.DiGraph:
        """
        Build a demo threat intelligence graph.
        Nodes: IOCs, Threat Actors, Campaigns, Attack Patterns
        Edges: Relationships between them
        """
        G = nx.DiGraph()

        # Add threat actor nodes
        G.add_node("ta_lazarus", label="Lazarus Group", type="threat_actor",
                   risk_score=99, group="actor")
        G.add_node("ta_apt29", label="APT-29 (Cozy Bear)", type="threat_actor",
                   risk_score=97, group="actor")

        # Add campaign nodes
        G.add_node("camp_op_dream", label="Operation Dream Job", type="campaign",
                   risk_score=90, group="campaign")
        G.add_node("camp_solarwinds", label="SolarWinds Attack", type="campaign",
                   risk_score=99, group="campaign")

        # Add IOC nodes (IPs, domains, hashes)
        G.add_node("ip_192", label="192.168.1.100", type="ip", risk_score=95, group="ioc")
        G.add_node("ip_185", label="185.220.101.45", type="ip", risk_score=61, group="ioc")
        G.add_node("domain_evil", label="evil-domain.xyz", type="domain", risk_score=88, group="ioc")
        G.add_node("domain_c2", label="c2.malware.net", type="domain", risk_score=92, group="ioc")
        G.add_node("hash_ransom", label="a3f5d8e9...lock", type="hash", risk_score=72, group="ioc")
        G.add_node("url_drop", label="malware.download/payload", type="url", risk_score=99, group="ioc")

        # Add infrastructure nodes
        G.add_node("infra_vps1", label="Bulletproof VPS (NL)", type="infrastructure",
                   risk_score=85, group="infra")
        G.add_node("infra_vps2", label="Hosting (RU)", type="infrastructure",
                   risk_score=78, group="infra")

        # Add MITRE technique nodes
        G.add_node("att_t1071", label="T1071 - C2 over HTTP", type="technique", risk_score=50, group="technique")
        G.add_node("att_t1566", label="T1566 - Phishing", type="technique", risk_score=60, group="technique")

        # Add relationships (edges)
        G.add_edge("ta_lazarus", "camp_op_dream", relationship="ATTRIBUTED_TO")
        G.add_edge("ta_apt29", "camp_solarwinds", relationship="ATTRIBUTED_TO")
        G.add_edge("camp_op_dream", "ip_192", relationship="USES")
        G.add_edge("camp_op_dream", "domain_evil", relationship="USES")
        G.add_edge("camp_solarwinds", "domain_c2", relationship="USES")
        G.add_edge("camp_solarwinds", "ip_185", relationship="USES")
        G.add_edge("ip_192", "infra_vps1", relationship="HOSTED_ON")
        G.add_edge("domain_evil", "infra_vps2", relationship="HOSTED_ON")
        G.add_edge("domain_c2", "infra_vps2", relationship="HOSTED_ON")
        G.add_edge("ip_192", "ip_185", relationship="COMMUNICATES_WITH")
        G.add_edge("domain_evil", "url_drop", relationship="SERVES")
        G.add_edge("url_drop", "hash_ransom", relationship="DELIVERS")
        G.add_edge("camp_op_dream", "att_t1566", relationship="USES_TECHNIQUE")
        G.add_edge("camp_solarwinds", "att_t1071", relationship="USES_TECHNIQUE")

        return G

    def get_graph_for_visualization(self) -> dict:
        """
        Format graph data for Cytoscape.js.
        Cytoscape expects elements array with node and edge objects.
        """
        elements = []

        # Add nodes
        for node_id, attrs in self.graph.nodes(data=True):
            elements.append({
                "data": {
                    "id": node_id,
                    "label": attrs.get("label", node_id),
                    "type": attrs.get("type", "unknown"),
                    "risk_score": attrs.get("risk_score", 0),
                    "group": attrs.get("group", "ioc"),
                }
            })

        # Add edges
        for source, target, attrs in self.graph.edges(data=True):
            elements.append({
                "data": {
                    "id": f"{source}-{target}",
                    "source": source,
                    "target": target,
                    "relationship": attrs.get("relationship", "RELATED_TO"),
                }
            })

        return {
            "elements": elements,
            "node_count": self.graph.number_of_nodes(),
            "edge_count": self.graph.number_of_edges()
        }

    def get_stats(self) -> dict:
        """Calculate graph analytics metrics."""
        try:
            # PageRank centrality - identifies most important/connected nodes
            pagerank = nx.pagerank(self.graph)
            top_nodes = sorted(pagerank.items(), key=lambda x: x[1], reverse=True)[:5]

            return {
                "total_nodes": self.graph.number_of_nodes(),
                "total_edges": self.graph.number_of_edges(),
                "most_connected": [
                    {"id": n, "label": self.graph.nodes[n].get("label", n), "score": round(s, 4)}
                    for n, s in top_nodes
                ],
                "density": round(nx.density(self.graph), 4),
            }
        except Exception as e:
            logger.error(f"Graph stats error: {e}")
            return {}

    def find_path(self, source: str, target: str) -> list:
        """Find shortest path between two nodes using Dijkstra."""
        try:
            return list(nx.shortest_path(self.graph, source, target))
        except nx.NetworkXNoPath:
            return []
        except nx.NodeNotFound:
            return []
