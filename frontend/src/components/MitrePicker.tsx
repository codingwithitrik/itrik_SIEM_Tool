import { useMemo } from "react";
import type { MitreCatalog } from "../types";

export const CUSTOM_TECHNIQUE = "__custom";

export interface MitrePickerState {
  tacticId: string;
  techniqueSelection: string;
  customTechniqueId: string;
  customTechniqueName: string;
}

export function initMitreState(
  catalog: MitreCatalog | null,
  tacticId: string | null | undefined,
  techniqueId: string | null | undefined,
  techniqueName?: string | null,
): MitrePickerState {
  if (!tacticId || !techniqueId) {
    return {
      tacticId: tacticId ?? "",
      techniqueSelection: "",
      customTechniqueId: "",
      customTechniqueName: "",
    };
  }
  const inCatalog = (catalog?.techniques ?? []).some(
    (t) => t.id === techniqueId && t.tactics.includes(tacticId),
  );
  if (inCatalog) {
    return {
      tacticId,
      techniqueSelection: techniqueId,
      customTechniqueId: "",
      customTechniqueName: "",
    };
  }
  return {
    tacticId,
    techniqueSelection: CUSTOM_TECHNIQUE,
    customTechniqueId: techniqueId,
    customTechniqueName: techniqueName ?? "",
  };
}

export function resolveMitrePayload(state: MitrePickerState): {
  mitre_tactic_id: string | null;
  mitre_technique_id: string | null;
  mitre_technique_name: string | null;
} {
  if (!state.tacticId) {
    return {
      mitre_tactic_id: null,
      mitre_technique_id: null,
      mitre_technique_name: null,
    };
  }
  const isCustom = state.techniqueSelection === CUSTOM_TECHNIQUE;
  return {
    mitre_tactic_id: state.tacticId,
    mitre_technique_id: (isCustom ? state.customTechniqueId : state.techniqueSelection).trim(),
    mitre_technique_name: isCustom ? state.customTechniqueName.trim() || null : null,
  };
}

export default function MitrePicker({
  catalog,
  state,
  onChange,
  allowNone = false,
  disabled = false,
}: {
  catalog: MitreCatalog | null;
  state: MitrePickerState;
  onChange: (next: MitrePickerState) => void;
  allowNone?: boolean;
  disabled?: boolean;
}) {
  const techniqueOptions = useMemo(
    () => (catalog?.techniques ?? []).filter((t) => t.tactics.includes(state.tacticId)),
    [catalog, state.tacticId],
  );

  const hasTactic = state.tacticId !== "";

  return (
    <div className="form-grid">
      <label>
        Tactic
        <select
          value={state.tacticId}
          disabled={disabled}
          onChange={(e) =>
            onChange({
              ...state,
              tacticId: e.target.value,
              techniqueSelection: "",
              customTechniqueId: "",
              customTechniqueName: "",
            })
          }
        >
          {allowNone && <option value="">None (clear MITRE mapping)</option>}
          {(catalog?.tactics ?? []).map((t) => (
            <option key={t.id} value={t.id}>{t.id} {t.name}</option>
          ))}
        </select>
      </label>

      {hasTactic && (
        <label>
          Technique
          <select
            required
            value={state.techniqueSelection}
            disabled={disabled}
            onChange={(e) => onChange({ ...state, techniqueSelection: e.target.value })}
          >
            <option value="" disabled>Choose a technique…</option>
            {techniqueOptions.map((t) => (
              <option key={t.id} value={t.id}>{t.id} {t.name}</option>
            ))}
            <option value={CUSTOM_TECHNIQUE}>Other technique ID…</option>
          </select>
        </label>
      )}

      {hasTactic && state.techniqueSelection === CUSTOM_TECHNIQUE && (
        <>
          <label>
            Technique ID
            <input
              required
              disabled={disabled}
              placeholder="T1649"
              pattern="T[0-9]{4}(\.[0-9]{3})?"
              value={state.customTechniqueId}
              onChange={(e) =>
                onChange({ ...state, customTechniqueId: e.target.value.toUpperCase() })
              }
            />
          </label>
          <label>
            Technique name
            <input
              required
              disabled={disabled}
              value={state.customTechniqueName}
              onChange={(e) => onChange({ ...state, customTechniqueName: e.target.value })}
            />
          </label>
        </>
      )}
    </div>
  );
}
