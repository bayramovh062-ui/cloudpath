import { useEffect, useRef } from "react";
import cytoscape from "cytoscape";

const KIND = {
  user: "#3B82F6", role: "#A855F7", lambda: "#F97316",
  permission: "#64748B", outcome: "#DC2626", group: "#14B8A6",
  bucket: "#0EA5E9", ec2: "#84CC16",
};
export const edgeId = (s, t) => `${s}>${t}`;

/**
 * graph: {nodes:[{id,label,kind,admin,position?}], edges:[{source,target,attack}]}
 * replay/step: highlight walked attack edges (yellow), remaining ones stay dim red.
 * preset: nodes carry their own `position`.
 */
export default function Graph({ graph, replay = null, step = -1, height = 460, preset = false, compact = false }) {
  const box = useRef();
  const cy = useRef();

  useEffect(() => {
    const elements = [
      ...graph.nodes.map((n) => ({ data: { ...n }, position: n.position })),
      ...graph.edges.map((e) => ({
        data: { id: edgeId(e.source, e.target), source: e.source, target: e.target, attack: e.attack },
      })),
    ];
    cy.current = cytoscape({
      container: box.current,
      elements,
      userZoomingEnabled: !compact,
      layout: preset
        ? { name: "preset", padding: 40 }
        : { name: "breadthfirst", directed: true, padding: 24, spacingFactor: compact ? 0.9 : 1.2 },
      style: [
        { selector: "node", style: {
            label: "data(label)", "font-size": compact ? 9 : 11, color: "#CBD5E1",
            "font-family": "Source Code Pro, monospace", "text-valign": "bottom", "text-margin-y": 5,
            "background-color": (n) => KIND[n.data("kind")] || "#64748B",
            width: compact ? 22 : 34, height: compact ? 22 : 34 } },
        { selector: "node[?admin]", style: { "border-width": 3, "border-color": "#EAB308" } },
        { selector: "node[kind = 'outcome']", style: { label: "Administrator", color: "#FDE68A" } },
        { selector: "node[kind = 'permission']", style: { "background-color": "#1E293B", "border-width": 2, "border-color": "#64748B" } },
        { selector: "edge", style: {
            width: 1.5, "line-color": "#475569", "target-arrow-color": "#475569",
            "target-arrow-shape": "triangle", "curve-style": "bezier" } },
        { selector: "edge[?attack]", style: { "line-color": "#DC2626", "target-arrow-color": "#DC2626", width: 3 } },
        { selector: "edge.dim", style: { opacity: 0.45, "line-style": "dashed" } },
        { selector: "edge.hit", style: { opacity: 1, "line-style": "solid", "line-color": "#FBBF24", "target-arrow-color": "#FBBF24", width: 5 } },
        { selector: "node.hit", style: { "border-width": 4, "border-color": "#FBBF24" } },
      ],
    });
    return () => cy.current.destroy();
  }, [graph, preset, compact]);

  useEffect(() => {
    const c = cy.current;
    if (!c) return;
    c.elements().removeClass("hit dim");
    if (!replay) return;
    c.edges("[?attack]").addClass("dim");
    replay.slice(0, step + 1).forEach((s) => {
      const edge = c.getElementById(edgeId(s.source, s.target));
      edge.removeClass("dim").addClass("hit");
      c.getElementById(s.target).addClass("hit");
    });
  }, [graph, replay, step]);

  return <div ref={box} style={{ height }} className="w-full bg-surface border border-border rounded" />;
}
