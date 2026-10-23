//! Heranca entre modelos, resolvida na PUBLICACAO (ARQUITETURA.md: o bundle publicado e plano e
//! imutavel, referenciado por hash). Ordem: os modelos de `extends` na ordem da lista (o ultimo
//! sobrepoe o anterior) e, por cima, o proprio modelo.
//!
//! * mapas nomeados (`flows`, `facts`, `actions`, `sanitization`): uniao por nome, o de cima vence.
//!   Uma regra de redacao herdada pode ser sobrescrita, nunca removida;
//! * listas ordenadas (`transports`, `session_init`, `detection.*`, `normalization.volatile_lines`):
//!   a lista de cima substitui a de baixo quando nao e vazia;
//! * `capabilities` e `fixtures`: uniao; `limits`: campo a campo;
//! * `identity`, `id`, `title` e `maturity`: sempre os do proprio modelo (maturidade nao e herdada).

use std::collections::BTreeSet;

use crate::{
    ModelError, canonical_model, limits,
    model::{Detection, Limits, Model, Normalization, Resolved, ResolvedParent},
    sha256_hex,
};

pub type Catalog<'a> = &'a dyn Fn(&str) -> Option<Model>;

pub fn resolve(model: Model, catalog: Catalog<'_>) -> Result<Model, ModelError> {
    let mut stack = vec![model.id.clone()];
    resolve_inner(model, catalog, &mut stack)
}

fn resolve_inner(
    model: Model,
    catalog: Catalog<'_>,
    stack: &mut Vec<String>,
) -> Result<Model, ModelError> {
    if model.extends.is_empty() {
        return Ok(model);
    }
    // O proprio modelo ocupa a posicao 0 da pilha: `stack.len() - 1` e a profundidade em que o
    // modelo-base a ser aberto estaria.
    if stack.len() > limits::MAX_INHERITANCE_DEPTH {
        return Err(ModelError::InheritanceTooDeep);
    }
    let mut base: Option<Model> = None;
    let mut from = Vec::new();
    let mut depth = 0_usize;
    for parent_id in &model.extends {
        if stack.contains(parent_id) {
            let mut path = stack.clone();
            path.push(parent_id.clone());
            return Err(ModelError::InheritanceCycle(path));
        }
        let parent = catalog(parent_id)
            .filter(|parent| parent.id == *parent_id)
            .ok_or_else(|| ModelError::MissingParent(parent_id.clone()))?;
        stack.push(parent_id.clone());
        let parent = resolve_inner(parent, catalog, stack)?;
        stack.pop();
        depth = depth.max(1 + parent.resolved.as_ref().map_or(0, |r| usize::from(r.depth)));
        if depth > limits::MAX_INHERITANCE_DEPTH {
            return Err(ModelError::InheritanceTooDeep);
        }
        from.push(ResolvedParent {
            id: parent_id.clone(),
            sha256: sha256_hex(&canonical_model(&parent)?),
        });
        base = Some(match base {
            None => parent,
            Some(earlier) => overlay(earlier, parent),
        });
    }
    let Some(base) = base else {
        return Ok(model);
    };
    let mut result = overlay(base, model);
    result.extends = Vec::new();
    result.resolved = Some(Resolved {
        from,
        depth: u8::try_from(depth).map_err(|_| ModelError::InheritanceTooDeep)?,
    });
    Ok(result)
}

fn pick<T>(over: Vec<T>, base: Vec<T>) -> Vec<T> {
    if over.is_empty() { base } else { over }
}

/// `over` sobre `base` (ver o topo do modulo).
fn overlay(base: Model, over: Model) -> Model {
    let mut flows = base.flows;
    flows.extend(over.flows);
    let mut facts = base.facts;
    facts.extend(over.facts);
    let mut sanitization = base.sanitization;
    sanitization.extend(over.sanitization);
    let mut actions = base.actions;
    actions.extend(over.actions);
    let capabilities: BTreeSet<_> = base
        .capabilities
        .into_iter()
        .chain(over.capabilities)
        .collect();
    let mut fixtures = base.fixtures;
    for fixture in over.fixtures {
        match fixtures
            .iter_mut()
            .find(|existing| existing.id == fixture.id)
        {
            Some(existing) => *existing = fixture,
            None => fixtures.push(fixture),
        }
    }
    Model {
        schema: over.schema,
        id: over.id,
        title: over.title,
        extends: over.extends,
        identity: over.identity,
        detection: Detection {
            banner: pick(over.detection.banner, base.detection.banner),
            prompt: pick(over.detection.prompt, base.detection.prompt),
            sys_object_id: pick(over.detection.sys_object_id, base.detection.sys_object_id),
            sys_descr: pick(over.detection.sys_descr, base.detection.sys_descr),
        },
        transports: pick(over.transports, base.transports),
        session_init: pick(over.session_init, base.session_init),
        flows,
        facts,
        normalization: Normalization {
            volatile_lines: pick(
                over.normalization.volatile_lines,
                base.normalization.volatile_lines,
            ),
        },
        sanitization,
        actions,
        capabilities: capabilities.into_iter().collect(),
        limits: Limits {
            max_bytes: over.limits.max_bytes.or(base.limits.max_bytes),
            max_lines: over.limits.max_lines.or(base.limits.max_lines),
            max_duration_ms: over.limits.max_duration_ms.or(base.limits.max_duration_ms),
            step_timeout_ms: over.limits.step_timeout_ms.or(base.limits.step_timeout_ms),
        },
        fixtures,
        maturity: over.maturity,
        resolved: over.resolved,
    }
}
