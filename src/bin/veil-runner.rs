use std::io::{Read, Write};
use std::path::Path;
use veil::runner::{
    Error, Response, request,
    session::{MAX_FRAME, Request, decode},
};

fn client() -> Result<(), Error> {
    let mut bytes = Vec::new();
    std::io::stdin()
        .take(MAX_FRAME as u64 + 1)
        .read_to_end(&mut bytes)
        .map_err(|_| Error::Invalid)?;
    let message: Request = decode(&bytes)?;
    let endpoint = std::env::var_os("VEIL_RUNNER_SOCKET").ok_or(Error::Unavailable)?;
    let response = request(Path::new(&endpoint), &message)?;
    if let Response::Result { stdout, stderr } = response {
        std::io::stdout()
            .write_all(stdout.as_bytes())
            .map_err(|_| Error::Cancelled)?;
        std::io::stderr()
            .write_all(stderr.as_bytes())
            .map_err(|_| Error::Cancelled)?;
    } else {
        let mut bytes = serde_json::to_vec(&response).map_err(|_| Error::Invalid)?;
        bytes.push(b'\n');
        std::io::stdout()
            .write_all(&bytes)
            .map_err(|_| Error::Cancelled)?;
    }
    Ok(())
}

#[cfg(all(target_os = "linux", target_arch = "x86_64"))]
fn image_id(image: &Path) -> Result<(), Error> {
    if !rustix::process::geteuid().is_root() {
        return Err(Error::Denied);
    }
    let digest = veil::runner::linux::image_digest(image)?;
    println!("{}", blake3::Hash::from_bytes(digest).to_hex());
    Ok(())
}

fn main() {
    let args = std::env::args_os().skip(1).collect::<Vec<_>>();
    let result = match args.as_slice() {
        [command] if command == "request" => client(),
        #[cfg(all(target_os = "linux", target_arch = "x86_64"))]
        [command, configs @ ..] if command == "serve" => veil::runner::service::serve(configs),
        #[cfg(all(target_os = "linux", target_arch = "x86_64"))]
        [command, image] if command == "image-id" => image_id(Path::new(image)),
        #[cfg(all(target_os = "linux", target_arch = "x86_64"))]
        [command] if command == "intake" => veil::runner::supervisor::intake(),
        _ => Err(Error::Unavailable),
    };
    if let Err(error) = result {
        eprintln!("{}", error.code());
        std::process::exit(1);
    }
}
