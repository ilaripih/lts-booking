import type { DeepKeys, DeepValue, UpdateMetaOptions, Updater } from "@tanstack/react-form";
import { useEffect, useRef } from "react";

export interface QuerySyncFormApi<TFormData> {
  readonly state: { readonly isDirty: boolean };
  reset: (values?: TFormData) => void;
  getFieldMeta: (field: DeepKeys<TFormData>) => { readonly isDirty?: boolean } | undefined;
  setFieldValue: <TField extends DeepKeys<TFormData>>(
    field: TField,
    updater: Updater<DeepValue<TFormData, TField>>,
    opts?: UpdateMetaOptions,
  ) => void;
}

function isPlainRecord(value: unknown): value is Record<string, unknown> {
  return typeof value === "object" && value !== null && !Array.isArray(value);
}

export function isDeepEqual(a: unknown, b: unknown): boolean {
  if (Object.is(a, b)) {
    return true;
  }
  if (Array.isArray(a) && Array.isArray(b)) {
    if (a.length !== b.length) {
      return false;
    }
    return a.every((item, index) => isDeepEqual(item, b[index]));
  }
  if (isPlainRecord(a) && isPlainRecord(b)) {
    const aKeys = Object.keys(a);
    const bKeys = Object.keys(b);
    if (aKeys.length !== bKeys.length) {
      return false;
    }
    return aKeys.every((key) => Object.hasOwn(b, key) && isDeepEqual(a[key], b[key]));
  }
  return false;
}

/**
 * Updates a single form field from refreshed server data only when the user
 * has not modified that field locally. Preserves pristine/dirty metadata so
 * subsequent background refetches can continue updating untouched fields.
 */
export function syncCleanField<TFormData, TField extends DeepKeys<TFormData>>(
  form: QuerySyncFormApi<TFormData>,
  field: TField,
  value: DeepValue<TFormData, TField>,
): void {
  if (!form.getFieldMeta(field)?.isDirty) {
    form.setFieldValue(field, value, { dontUpdateMeta: true, dontValidate: true });
  }
}

export interface UseSyncQueryFormOptions<TFormData> {
  /**
   * Optional handler invoked when `serverValues` changes while the form has
   * unsaved local edits (`form.state.isDirty === true`). Typically calls
   * `syncCleanField` for each untouched field so background refetches refresh
   * unedited fields without clobbering unsaved edits. When omitted, dirty forms
   * ignore background refetches completely until reset.
   */
  onSyncDirty?: (nextValues: TFormData, prevValues: TFormData) => void;
}

/**
 * Synchronizes a TanStack Form instance with updated TanStack Query data
 * without overwriting unsaved user edits during background refetches.
 */
export function useSyncQueryForm<TFormData>(
  form: QuerySyncFormApi<TFormData>,
  serverValues: TFormData,
  options?: UseSyncQueryFormOptions<TFormData>,
): void {
  const prevServerValuesRef = useRef<TFormData>(serverValues);
  const onSyncDirty = options?.onSyncDirty;

  useEffect(() => {
    const prevValues = prevServerValuesRef.current;
    if (isDeepEqual(prevValues, serverValues)) {
      return;
    }
    prevServerValuesRef.current = serverValues;

    if (!form.state.isDirty) {
      form.reset(serverValues);
      return;
    }

    onSyncDirty?.(serverValues, prevValues);
  }, [form, serverValues, onSyncDirty]);
}
