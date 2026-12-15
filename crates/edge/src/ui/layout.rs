pub const TOKENS_CSS: &str = include_str!("tokens.css");

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum NodeHealth {
    Ok,
    Warn,
    Err,
    Unknown,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum NodeKind {
    Browser,
    Edge,
    Origin,
}

pub struct TopologyNode<'a> {
    pub kind_key: &'static str,
    pub health_key: &'static str,
    pub badge_cls: &'static str,
    pub state_cls: &'static str,
    pub label: &'a str,
    pub sublabel: &'a str,
    pub state_text: &'a str,
}

impl<'a> TopologyNode<'a> {
    pub fn new(
        kind: NodeKind,
        label: &'a str,
        sublabel: &'a str,
        state_text: &'a str,
        health: NodeHealth,
    ) -> Self {
        let kind_key = match kind {
            NodeKind::Browser => "browser",
            NodeKind::Edge => "edge",
            NodeKind::Origin => "origin",
        };
        let (health_key, badge_cls, state_cls) = match health {
            NodeHealth::Ok => ("ok", "ot-badge--ok", "ot-state--ok"),
            NodeHealth::Warn => ("warn", "ot-badge--warn", "ot-state--warn"),
            NodeHealth::Err => ("err", "ot-badge--err", "ot-state--err"),
            NodeHealth::Unknown => ("unknown", "ot-badge--unknown", "ot-state--unknown"),
        };
        Self {
            kind_key,
            health_key,
            badge_cls,
            state_cls,
            label,
            sublabel,
            state_text,
        }
    }
}
