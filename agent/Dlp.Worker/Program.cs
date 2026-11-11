// Dlp.Worker / Program.cs
// Purpose: sandboxed parser process (IMPL-DLP-01 2.1.1). PLACEHOLDER until build step A4.
// Target behaviour (A4): started by ScanScheduler inside a JobObject (256 MB, one CPU, kill on
// close) with a restricted, low-integrity token; reads a job (file bytes and metadata) from stdin,
// runs Dlp.Detection.DetectionPipeline and writes the finding record to stdout. It needs no file
// system, network or registry access. See docs/architecture-validation.md items 6 and 7 for the
// worker-reuse and restricted-token recommendations to settle in A4.
// Security: until A4 defines and tests the stdin/stdout protocol, the process refuses to run.

Console.Error.WriteLine("Dlp.Worker is not implemented yet (build step A4).");
return 2;
