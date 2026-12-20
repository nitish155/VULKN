import { render, screen } from "@testing-library/react";
import App from "./App";

test("renders VULKN login screen when unauthenticated", () => {
  localStorage.clear();
  render(<App />);
  expect(screen.getByText(/VULKN/i)).toBeInTheDocument();
  expect(screen.getByPlaceholderText(/operator@vulkn\.dev/i)).toBeInTheDocument();
  expect(screen.getByRole("button", { name: /Create Account/i })).toBeInTheDocument();
});
