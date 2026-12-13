import { createFormHook } from "@tanstack/react-form";
import { FormMultiSelect, FormSelect, FormSwitch, FormTextField } from "./fields";
import { fieldContext, formContext } from "./formContext";

export const { useAppForm, withForm, withFieldGroup } = createFormHook({
  fieldContext,
  formContext,
  fieldComponents: {
    TextField: FormTextField,
    Select: FormSelect,
    MultiSelect: FormMultiSelect,
    Switch: FormSwitch,
  },
  formComponents: {},
});

export { extractErrorMessage, formatFormError, getFieldErrorMessage } from "./errors";
export type {
  FormMultiSelectProps,
  FormSelectProps,
  FormSwitchProps,
  FormTextFieldProps,
} from "./fields";
export { useFieldContext, useFormContext } from "./formContext";
export {
  isDeepEqual,
  syncCleanField,
  useSyncQueryForm,
  type QuerySyncFormApi,
  type UseSyncQueryFormOptions,
} from "./syncQueryForm";
