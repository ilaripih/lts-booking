import { Checkbox, ListItemText, MenuItem } from "@mui/material";
import { revalidateLogic } from "@tanstack/react-form";
import { render, screen, waitFor } from "@testing-library/react";
import userEvent from "@testing-library/user-event";
import type { ReactElement } from "react";
import { I18nextProvider } from "react-i18next";
import { describe, expect, it, vi } from "vitest";
import { z } from "zod";
import { i18n } from "../i18n";
import {
  extractErrorMessage,
  formatFormError,
  getFieldErrorMessage,
  isDeepEqual,
  syncCleanField,
  useAppForm,
  useSyncQueryForm,
} from "./index";

function renderForm(ui: ReactElement) {
  const result = render(<I18nextProvider i18n={i18n}>{ui}</I18nextProvider>);
  return {
    ...result,
    rerenderForm: (nextUi: ReactElement) =>
      result.rerender(<I18nextProvider i18n={i18n}>{nextUi}</I18nextProvider>),
  };
}

describe("forms/errors", () => {
  it("extracts messages from strings and Standard Schema issue objects", () => {
    expect(extractErrorMessage("missing_parameter")).toBe("missing_parameter");
    expect(extractErrorMessage({ message: "invalid_email", path: ["email"] })).toBe(
      "invalid_email",
    );
    expect(extractErrorMessage(null)).toBe("");
    expect(extractErrorMessage(42)).toBe("");
  });

  it("formats known error codes via translateError and leaves unknown strings intact", () => {
    const t = i18n.getFixedT("fi");
    expect(formatFormError(t, { message: "invalid_email" })).toBe("Virheellinen sähköpostiosoite");
    expect(formatFormError(t, "invalid_time_format")).toBe("Virheellinen kellonaika (muoto HH:MM)");
    expect(formatFormError(t, "Custom message")).toBe("Custom message");
    expect(formatFormError(t, undefined)).toBe("");
  });

  it("returns localized field errors only when touched", () => {
    const t = i18n.getFixedT("fi");
    expect(
      getFieldErrorMessage(t, { errors: [{ message: "missing_parameter" }], isTouched: false }),
    ).toBeUndefined();
    expect(
      getFieldErrorMessage(t, { errors: [{ message: "missing_parameter" }], isTouched: true }),
    ).toBe("Pakollinen kenttä jäi täyttämättä");
    expect(getFieldErrorMessage(t, { errors: [], isTouched: true })).toBeUndefined();
  });
});

describe("forms/isDeepEqual", () => {
  it("compares primitives, arrays, and nested objects structurally", () => {
    expect(isDeepEqual({ a: "1", b: ["x", "y"] }, { a: "1", b: ["x", "y"] })).toBe(true);
    expect(isDeepEqual({ a: "1", b: ["x"] }, { a: "1", b: ["x", "y"] })).toBe(false);
    expect(isDeepEqual({ a: { nested: 1 } }, { a: { nested: 2 } })).toBe(false);
  });
});

interface SampleValues {
  title: string;
  category: string;
  tags: string[];
  active: boolean;
}

const sampleSchema = z.object({
  title: z.string().refine((v) => v.trim().length > 0, { message: "missing_parameter" }),
  category: z.string(),
  tags: z.array(z.string()),
  active: z.boolean(),
});

function SampleForm({
  serverValues,
  syncDirtyFields = true,
  onSubmit,
}: {
  serverValues: SampleValues;
  syncDirtyFields?: boolean;
  onSubmit: (values: SampleValues) => void;
}) {
  const form = useAppForm({
    defaultValues: serverValues,
    validationLogic: revalidateLogic({ mode: "blur", modeAfterSubmission: "change" }),
    validators: { onDynamic: sampleSchema },
    onSubmit: ({ value }) => {
      onSubmit(value);
    },
  });

  useSyncQueryForm(
    form,
    serverValues,
    syncDirtyFields
      ? {
          onSyncDirty: (next) => {
            syncCleanField(form, "title", next.title);
            syncCleanField(form, "category", next.category);
            syncCleanField(form, "tags", next.tags);
            syncCleanField(form, "active", next.active);
          },
        }
      : undefined,
  );

  return (
    <form
      onSubmit={(e) => {
        e.preventDefault();
        void form.handleSubmit();
      }}
      noValidate
    >
      <form.AppField name="title">
        {(field) => <field.TextField label="Title" required />}
      </form.AppField>

      <form.AppField name="category">
        {(field) => (
          <field.Select label="Category">
            <MenuItem value="a">Option A</MenuItem>
            <MenuItem value="b">Option B</MenuItem>
          </field.Select>
        )}
      </form.AppField>

      <form.AppField name="tags">
        {(field) => (
          <field.MultiSelect label="Tags">
            {["indoor", "outdoor"].map((tag) => (
              <MenuItem key={tag} value={tag}>
                <Checkbox checked={field.state.value.includes(tag)} />
                <ListItemText primary={tag} />
              </MenuItem>
            ))}
          </field.MultiSelect>
        )}
      </form.AppField>

      <form.AppField name="active">{(field) => <field.Switch label="Active" />}</form.AppField>

      <button type="submit">Submit</button>
    </form>
  );
}

describe("forms primitives & useSyncQueryForm", () => {
  it("validates with Zod, renders localized field errors, and submits typed values", async () => {
    const onSubmit = vi.fn();
    const user = userEvent.setup();

    renderForm(
      <SampleForm
        serverValues={{ title: "", category: "a", tags: [], active: false }}
        onSubmit={onSubmit}
      />,
    );

    await user.click(screen.getByRole("button", { name: "Submit" }));

    const titleInput = screen.getByLabelText(/Title/i);
    expect(titleInput).toBeInvalid();
    expect(titleInput).toHaveAccessibleDescription("Pakollinen kenttä jäi täyttämättä");
    expect(onSubmit).not.toHaveBeenCalled();

    await user.type(titleInput, "Court A");
    await user.click(screen.getByRole("combobox", { name: "Category" }));
    await user.click(await screen.findByRole("option", { name: "Option B" }));
    await user.click(screen.getByRole("switch", { name: "Active" }));

    await user.click(screen.getByRole("button", { name: "Submit" }));

    await waitFor(() => {
      expect(onSubmit).toHaveBeenCalledWith({
        title: "Court A",
        category: "b",
        tags: [],
        active: true,
      });
    });
  });

  it("refreshes clean fields from updated server values while preserving dirty edits", async () => {
    const onSubmit = vi.fn();
    const user = userEvent.setup();

    const { rerenderForm } = renderForm(
      <SampleForm
        serverValues={{ title: "Initial", category: "a", tags: [], active: false }}
        onSubmit={onSubmit}
      />,
    );

    const titleInput = screen.getByLabelText(/Title/i);
    await user.clear(titleInput);
    await user.type(titleInput, "Local Draft");

    rerenderForm(
      <SampleForm
        serverValues={{ title: "Server Title", category: "b", tags: ["indoor"], active: true }}
        onSubmit={onSubmit}
      />,
    );

    await waitFor(() => {
      expect(screen.getByRole("switch", { name: "Active" })).toBeChecked();
    });
    expect(titleInput).toHaveValue("Local Draft");
    expect(screen.getByRole("combobox", { name: "Category" })).toHaveTextContent("Option B");
  });

  it("ignores server updates completely on dirty forms when onSyncDirty is omitted", async () => {
    const onSubmit = vi.fn();
    const user = userEvent.setup();

    const { rerenderForm } = renderForm(
      <SampleForm
        serverValues={{ title: "Initial", category: "a", tags: [], active: false }}
        syncDirtyFields={false}
        onSubmit={onSubmit}
      />,
    );

    const titleInput = screen.getByLabelText(/Title/i);
    await user.clear(titleInput);
    await user.type(titleInput, "Local Draft");

    rerenderForm(
      <SampleForm
        serverValues={{ title: "Server Title", category: "b", tags: [], active: true }}
        syncDirtyFields={false}
        onSubmit={onSubmit}
      />,
    );

    expect(titleInput).toHaveValue("Local Draft");
    expect(screen.getByRole("switch", { name: "Active" })).not.toBeChecked();
  });
});
