import { Component, type ErrorInfo, type ReactNode } from "react";

interface ErrorBoundaryProps {
  children: ReactNode;
}

interface ErrorBoundaryState {
  error: Error | null;
  componentStack: string;
}

export class ErrorBoundary extends Component<ErrorBoundaryProps, ErrorBoundaryState> {
  state: ErrorBoundaryState = { error: null, componentStack: "" };

  static getDerivedStateFromError(error: Error): Partial<ErrorBoundaryState> {
    return { error };
  }

  componentDidCatch(error: Error, info: ErrorInfo): void {
    this.setState({ error, componentStack: info.componentStack ?? "" });
  }

  render(): ReactNode {
    if (this.state.error !== null) {
      return (
        <div className="error-state" role="alert">
          <h1>The console hit an unexpected error</h1>
          <p>{this.state.error.message}</p>
          <details>
            <summary>Diagnostic details</summary>
            <pre>{this.state.componentStack}</pre>
          </details>
          <button
            type="button"
            className="button"
            onClick={() => this.setState({ error: null, componentStack: "" })}
          >
            Reload the console view
          </button>
        </div>
      );
    }
    return this.props.children;
  }
}
