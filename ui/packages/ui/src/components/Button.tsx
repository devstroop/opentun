import type { ButtonHTMLAttributes } from "react";

export interface ButtonProps extends ButtonHTMLAttributes<HTMLButtonElement> {
  variant?: "default" | "primary" | "danger";
  size?: "md" | "sm";
}

export function Button({
  variant = "default",
  size = "md",
  className = "",
  ...rest
}: ButtonProps) {
  const variantCls =
    variant === "primary"
      ? "ot-btn--primary"
      : variant === "danger"
        ? "ot-btn--danger"
        : "";
  const sizeCls = size === "sm" ? "ot-btn--sm" : "";
  return (
    <button
      className={`ot-btn ${variantCls} ${sizeCls} ${className}`.trim()}
      {...rest}
    />
  );
}
