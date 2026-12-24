//! The index together with every use, and what can be said about one definition from both.

use std::collections::{HashMap, HashSet};
use std::path::Path;

use crate::explore::fingerprint::{content_key, function, is_function};
use crate::explore::index::{DefId, Index, Kind};
use crate::json::Json;
use crate::explore::walk::{walk_workspace, Facts, FileUses, Ref, Use};

const DESCRIPTIONS_JSONL: &str = "scripts/duplicates/descriptions.jsonl";
const DESCRIPTIONS_LEGACY: &str = "scripts/duplicates/descriptions.json";

/// Who can use a definition.
#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub enum Visibility {
    File,
    Package,
    Everyone,
}

pub struct Workspace {
    pub index: Index,
    pub uses: Vec<FileUses>,
    uses_of: Vec<Vec<(u32, u32)>>,
    uses_in: Vec<Vec<(u32, u32)>>,
    visibility: Vec<Visibility>,
    /// One-sentence descriptions people or agents wrote, by the code they describe.
    authored: HashMap<String, String>,
}

impl Workspace {
    pub fn load(root: &Path) -> Result<Workspace, String> {
        let index = Index::load(root)?;
        let uses = walk_workspace(&index);
        let n = index.defs.len();
        let (mut uses_of, mut uses_in) = (vec![Vec::new(); n], vec![Vec::new(); n]);
        for (file, u) in uses.iter().enumerate() {
            for (i, r) in u.refs.iter().enumerate() {
                uses_of[r.def].push((file as u32, i as u32));
                if let Some(within) = r.within {
                    uses_in[within].push((file as u32, i as u32));
                }
            }
        }
        let mut visibility = vec![Visibility::File; n];
        let manifests = |file: &usize| index.files[*file].lang == "bedrock/package";
        let (packages, modules): (Vec<_>, Vec<_>) = (0..index.files.len()).partition(manifests);
        for (files, seen_by) in [(modules, Visibility::Package), (packages, Visibility::Everyone)] {
            for (_, ids) in files.iter().flat_map(|file| index.exports[*file].iter()) {
                ids.iter().for_each(|id| visibility[*id] = seen_by);
            }
        }
        for (id, def) in index.defs.iter().enumerate() {
            match (def.kind, def.parent) {
                (Kind::ExportC, _) => visibility[id] = Visibility::Everyone,
                (_, Some(parent)) => visibility[id] = visibility[parent],
                _ => {}
            }
        }
        let authored = load_authored_descriptions(&index.root)?;
        Ok(Workspace { index, uses, uses_of, uses_in, visibility, authored })
    }

    fn refs(&self, at: &[(u32, u32)]) -> impl Iterator<Item = &Ref> {
        at.iter().map(|(file, i)| &self.uses[*file as usize].refs[*i as usize]).collect::<Vec<_>>().into_iter()
    }

    /// Uses of a definition, in file and source order.
    pub fn uses_of(&self, id: DefId) -> impl Iterator<Item = &Ref> {
        self.refs(&self.uses_of[id])
    }

    /// Uses written inside a definition, in source order.
    pub fn uses_in(&self, id: DefId) -> impl Iterator<Item = &Ref> {
        self.refs(&self.uses_in[id])
    }

    pub fn visibility(&self, id: DefId) -> Visibility {
        self.visibility[id]
    }

    pub fn facts(&self, id: DefId) -> Option<&Facts> {
        self.uses[self.index.defs[id].file].facts.get(&id)
    }

    /// `path:line` of a definition.
    pub fn place(&self, id: DefId) -> String {
        format!("{}:{}", self.index.def_file(id).rel, self.index.def_line(id))
    }

    /// First and last line of a definition.
    pub fn lines(&self, id: DefId) -> (usize, usize) {
        let (f, def) = (self.index.def_file(id), &self.index.defs[id]);
        (f.line(def.from), f.line(def.to))
    }

    /// Callers with the calls each makes; a function passed as a value counts as a call.
    pub fn callers(&self, id: DefId) -> Vec<(DefId, Vec<&Ref>)> {
        let mut out: Vec<(DefId, Vec<&Ref>)> = Vec::new();
        for r in self.uses_of(id).filter(|r| is_call(r.how)) {
            let Some(within) = r.within else { continue };
            match out.iter_mut().find(|(d, _)| *d == within) {
                Some((_, refs)) => refs.push(r),
                None => out.push((within, vec![r])),
            }
        }
        out
    }

    /// Functions a definition calls, in the order it first does.
    pub fn callees(&self, id: DefId) -> Vec<DefId> {
        let mut seen = HashSet::new();
        let calls = self.uses_in(id).filter(|r| is_call(r.how) && self.index.defs[r.def].kind.is_callable());
        calls.filter(|r| seen.insert(r.def)).map(|r| r.def).collect()
    }

    /// The sentence written for exactly this code. Changing the function drops it.
    pub fn authored(&self, id: DefId) -> Option<&str> {
        if self.authored.is_empty() || !is_function(&self.index, id) {
            return None;
        }
        let key = content_key(&self.index, &function(&self.index, id, String::new()));
        self.authored.get(&key).map(String::as_str)
    }
}

pub fn is_call(how: Use) -> bool {
    matches!(how, Use::Call | Use::Value)
}

fn load_authored_descriptions(root: &Path) -> Result<HashMap<String, String>, String> {
    if let Ok(text) = std::fs::read_to_string(root.join(DESCRIPTIONS_JSONL)) {
        let mut map = HashMap::new();
        for (i, line) in text.lines().enumerate() {
            let trimmed = line.trim();
            if trimmed.is_empty() {
                continue;
            }
            match Json::parse(trimmed) {
                Ok(Json::Array(items)) if items.len() == 2 => {
                    if let (Some(k), Some(v)) = (items[0].as_str(), items[1].as_str()) {
                        map.insert(k.to_string(), v.to_string());
                    } else {
                        return Err(format!("{DESCRIPTIONS_JSONL}:{}: expected [string, string]", i + 1));
                    }
                }
                Ok(_) => return Err(format!("{DESCRIPTIONS_JSONL}:{}: expected [key, description] array", i + 1)),
                Err(e) => return Err(format!("{DESCRIPTIONS_JSONL}:{}: {e}", i + 1)),
            }
        }
        return Ok(map);
    }
    let Some(text) = std::fs::read_to_string(root.join(DESCRIPTIONS_LEGACY)).ok() else {
        return Ok(HashMap::new());
    };
    match Json::parse(&text) {
        Ok(Json::Object(entries)) => {
            Ok(entries.into_iter().filter_map(|(k, v)| Some((k, v.as_str()?.to_string()))).collect())
        }
        Ok(_) => Err(format!("{DESCRIPTIONS_LEGACY} is not a JSON object")),
        Err(e) => Err(format!("{DESCRIPTIONS_LEGACY}: {e}")),
    }
}
