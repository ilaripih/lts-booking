import { DatePicker, type DatePickerProps } from "@mui/x-date-pickers/DatePicker";
import { DatePickerLocalizationProvider } from "./DatePickerLocalizationProvider";

export function LocalizedDatePicker(props: DatePickerProps) {
  return (
    <DatePickerLocalizationProvider>
      <DatePicker {...props} />
    </DatePickerLocalizationProvider>
  );
}
