//! Where each resource goes in the copy, and the symlinks between them.

use std::collections::HashMap;
use std::os::unix::fs::symlink;
use std::path::Path;

use serde_json::Value;

use super::error::{WriteError, at};
use super::output::make_dirs;
use super::{PlacedLink, PlacedResource};
use crate::SafeResource;
use crate::markdown::visible_json;
use crate::names::Names;

pub(super) fn place(resources: &[SafeResource]) -> Vec<PlacedResource<'_>> {
    let mut sorted: Vec<&SafeResource> = resources.iter().collect();
    sorted.sort_by(|a, b| a.id().cmp(b.id()));
    let mut folders: HashMap<String, Names> = HashMap::new();
    // The region can come from an answer too. The same text always gives the same folder.
    let part = |text: &str| Names::default().claim(text);
    sorted
        .into_iter()
        .map(|resource| {
            let folder = format!(
                "aws/{}/{}/{}/{}",
                part(resource.account()),
                part(resource.region()),
                part(resource.service()),
                part(resource.kind())
            );
            let name = folders
                .entry(folder.clone())
                .or_default()
                .claim(resource.name());
            PlacedResource {
                resource,
                path: format!("{folder}/{name}"),
            }
        })
        .collect()
}

pub(super) fn connect<'a>(resources: &'a [PlacedResource<'a>]) -> Vec<PlacedLink<'a>> {
    let by_id: HashMap<&str, &PlacedResource<'_>> = resources
        .iter()
        .map(|placed| (placed.resource.id(), placed))
        .collect();
    resources
        .iter()
        .flat_map(|from| {
            from.resource.links().iter().map(|link| PlacedLink {
                from,
                to: by_id.get(link.to_ref.as_str()).copied(),
                link,
            })
        })
        .collect()
}

pub(super) fn make_resource_folder(
    root: &Path,
    placed: &PlacedResource<'_>,
) -> Result<(), WriteError> {
    let folder = root.join(&placed.path);
    make_dirs(&folder.join("links"))?;
    make_dirs(&folder.join("used-by"))
}

pub(super) fn config_text(placed: &PlacedResource<'_>) -> String {
    let config = Value::Object(placed.resource.config().clone());
    visible_json(&format!("{config:#}\n"))
}

pub(super) fn write_links(root: &Path, links: &[PlacedLink<'_>]) -> Result<(), WriteError> {
    let mut folders: HashMap<String, Names> = HashMap::new();
    let mut add = |from: &PlacedResource<'_>, side: &str, kind: &str, to: &PlacedResource<'_>| {
        let folder = format!("{}/{side}", from.path);
        let name = format!("{kind}__{}__{}", to.resource.kind(), to.resource.name());
        let name = folders.entry(folder.clone()).or_default().claim(&name);
        // From the folder that holds the link back up to the root, then down to the target.
        let up = "../".repeat(folder.split('/').count());
        let link = root.join(&folder).join(name);
        symlink(format!("{up}{}", to.path), &link).map_err(at(&link))
    };
    let mut seen = std::collections::HashSet::new();
    for PlacedLink { from, to, link } in links {
        let Some(to) = to else { continue };
        // The same link can be found in several fields. One symlink is enough.
        if seen.insert((from.resource.id(), &link.kind, to.resource.id())) {
            add(from, "links", &link.kind, to)?;
            add(to, "used-by", &link.kind, from)?;
        }
    }
    Ok(())
}
