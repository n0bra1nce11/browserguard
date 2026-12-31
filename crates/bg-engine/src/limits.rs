//! Resource limits. Callers may lower a limit; they can never exceed the ceilings.
use serde::{Deserialize, Serialize};

const MIB: usize = 1024 * 1024;

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase", default, deny_unknown_fields)]
pub struct Limits {
    pub max_input_bytes: usize,
    pub max_total_inflated_bytes: usize,
    pub max_entry_bytes: usize,
    pub max_entries: usize,
    pub max_source_bytes: usize,
    pub max_ratio: usize,
    pub max_name_bytes: usize,
    pub max_manifest_bytes: usize,
    pub max_json_depth: usize,
    pub max_js_depth: usize,
    pub max_references_per_file: usize,
    pub max_references: usize,
    pub max_graph_nodes: usize,
    pub max_graph_edges: usize,
}

impl Default for Limits {
    fn default() -> Self {
        Self {
            max_input_bytes: 20 * MIB,
            max_total_inflated_bytes: 64 * MIB,
            max_entry_bytes: 32 * MIB,
            max_entries: 5000,
            max_source_bytes: 2 * MIB,
            max_ratio: 200,
            max_name_bytes: 1024,
            max_manifest_bytes: MIB,
            max_json_depth: 64,
            max_js_depth: 256,
            max_references_per_file: 200,
            max_references: 2000,
            max_graph_nodes: 2000,
            max_graph_edges: 5000,
        }
    }
}

impl Limits {
    /// Applies hard ceilings so a caller cannot disable protection.
    #[must_use]
    pub fn clamped(self) -> Self {
        let d = Self::default();
        Self {
            max_input_bytes: self.max_input_bytes.min(2 * d.max_input_bytes),
            max_total_inflated_bytes: self
                .max_total_inflated_bytes
                .min(2 * d.max_total_inflated_bytes),
            max_entry_bytes: self.max_entry_bytes.min(d.max_entry_bytes),
            max_entries: self.max_entries.min(2 * d.max_entries),
            max_source_bytes: self.max_source_bytes.min(2 * d.max_source_bytes),
            max_ratio: self.max_ratio.min(d.max_ratio),
            max_name_bytes: self.max_name_bytes.min(d.max_name_bytes),
            max_manifest_bytes: self.max_manifest_bytes.min(d.max_manifest_bytes),
            max_json_depth: self.max_json_depth.min(d.max_json_depth),
            max_js_depth: self.max_js_depth.min(d.max_js_depth),
            max_references_per_file: self.max_references_per_file.min(d.max_references_per_file),
            max_references: self.max_references.min(d.max_references),
            max_graph_nodes: self.max_graph_nodes.min(d.max_graph_nodes),
            max_graph_edges: self.max_graph_edges.min(d.max_graph_edges),
        }
    }
}
