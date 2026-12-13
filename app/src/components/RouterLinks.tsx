import {
  Button,
  IconButton,
  Link as MuiLink,
  ListItemButton,
  type ButtonProps,
  type IconButtonProps,
  type LinkProps as MuiLinkProps,
  type ListItemButtonProps,
} from "@mui/material";
import { createLink } from "@tanstack/react-router";

type MuiLinkAdapterProps = Omit<MuiLinkProps, "href">;
type MuiButtonAdapterProps = Omit<ButtonProps<"a">, "href">;
type MuiListItemButtonAdapterProps = Omit<ListItemButtonProps<"a">, "href">;
type MuiIconButtonAdapterProps = Omit<IconButtonProps<"a">, "href">;

function MuiLinkAdapter(props: MuiLinkAdapterProps) {
  return <MuiLink component="a" {...props} />;
}

function MuiButtonAdapter(props: MuiButtonAdapterProps) {
  return <Button component="a" {...props} />;
}

function MuiListItemButtonAdapter(props: MuiListItemButtonAdapterProps) {
  return <ListItemButton component="a" {...props} />;
}

function MuiIconButtonAdapter(props: MuiIconButtonAdapterProps) {
  return <IconButton component="a" {...props} />;
}

export const RouterMuiLink = createLink(MuiLinkAdapter);
export const RouterButton = createLink(MuiButtonAdapter);
export const RouterListItemButton = createLink(MuiListItemButtonAdapter);
export const RouterIconButton = createLink(MuiIconButtonAdapter);
