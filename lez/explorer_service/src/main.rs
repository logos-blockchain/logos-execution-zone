#[expect(
    clippy::print_stdout,
    reason = "This is just simple and handy for such a small server"
)]
#[cfg(feature = "ssr")]
#[tokio::main]
async fn main() {
    use axum::Router;
    use clap::Parser;
    use explorer_service::App;
    use leptos::prelude::*;
    use leptos_axum::{LeptosRoutes as _, generate_route_list};
    use leptos_meta::MetaTags;

    /// LEZ Block Explorer Server CLI arguments.
    #[derive(Parser, Debug)]
    #[command(version, about, long_about = None)]
    struct Args {
        /// RPC URL of the sequencer to read from.
        #[arg(
            long,
            env = "SEQUENCER_RPC_URL",
            default_value = "http://localhost:3040"
        )]
        sequencer_rpc_url: String,
    }

    /// Restores the saved theme, and has the `.theme-toggle` button flip and save it.
    const THEME_SCRIPT: &str = "const root = document.documentElement; \
        root.dataset.theme = localStorage.getItem('theme') || 'dark'; \
        document.addEventListener('click', function (event) { \
            if (!event.target.closest('.theme-toggle')) return; \
            root.dataset.theme = root.dataset.theme === 'light' ? 'dark' : 'light'; \
            localStorage.setItem('theme', root.dataset.theme); \
        });";

    logging::init();

    let args = Args::parse();

    let conf = get_configuration(None).unwrap();
    let leptos_options = conf.leptos_options;
    let addr = leptos_options.site_addr;
    let routes = generate_route_list(App);

    // Create RPC client once
    tracing::info!(url = %args.sequencer_rpc_url, "Connecting to Sequencer RPC");
    let rpc_client = sequencer_service_rpc::SequencerClientBuilder::default()
        .max_response_size(sequencer_service_rpc::RESPONSE_BODY_MAX_SIZE)
        .build(&args.sequencer_rpc_url)
        .expect("Failed to create RPC client");

    // Build our application with routes
    let app = Router::new()
        .leptos_routes_with_context(
            &leptos_options,
            routes,
            {
                let rpc_client = rpc_client.clone();
                move || provide_context(rpc_client.clone())
            },
            {
                let leptos_options = leptos_options.clone();
                move || {
                    view! {
                        <!DOCTYPE html>
                        <html lang="en">
                            <head>
                                <meta charset="utf-8" />
                                <meta name="viewport" content="width=device-width, initial-scale=1" />
                                // Before the first paint, so a saved light theme does not flash dark.
                                <script inner_html=THEME_SCRIPT></script>
                                <AutoReload options=leptos_options.clone() />
                                <HydrationScripts options=leptos_options.clone() />
                                <MetaTags />
                            </head>
                            <body>
                                <App />
                            </body>
                        </html>
                    }
                }
            },
        )
        .fallback(leptos_axum::file_and_error_handler(|_| {
            view! { "Page not found" }
        }))
        .with_state(leptos_options);

    // Run the server
    let listener = tokio::net::TcpListener::bind(&addr).await.unwrap();
    println!("Listening on http://{addr}");
    axum::serve(listener, app.into_make_service())
        .await
        .unwrap();
}

#[cfg(not(feature = "ssr"))]
fn main() {
    // Client-only main - no-op since hydration is done via wasm_bindgen
}
