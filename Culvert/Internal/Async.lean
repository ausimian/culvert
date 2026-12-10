module

-- Everything here is private to the library, whose modules use `import all` to reach it.

import Std.Async.Timer
import Std.Sync.CancellationContext
import Culvert.Error

namespace Culvert.Internal

open Std.Async

/-- A one-shot promise carrying an operation's result or error. -/
abbrev Reply (α : Type) := IO.Promise (Except IO.Error α)

/-- Start `action` as a detached background task. -/
def fork (action : Async Unit) : Async Unit := background (t := AsyncTask) action

/-- Run `action` and resolve `reply` with its result or error. -/
def complete {α : Type} (action : Async α) (reply : Reply α) : Async Unit := do
  let result ← try
    pure (.ok (← action))
  catch error =>
    pure (.error error)
  reply.resolve result

/-- Wait for `reply`, returning its result or rethrowing its error. -/
def awaitReply {α : Type} (reply : Reply α) : Async α :=
  Async.ofPromise (pure reply)

/-- Race an operation that can be explicitly aborted by its caller. -/
def awaitDeadline {α : Type} (reply : Reply α) (ms : UInt32) (operation : Operation)
    (cancel : Option Std.CancellationContext := none) : Async α := do
  let timer ← Sleep.mk (Int.ofNat ms.toNat |> Std.Time.Millisecond.Offset.ofInt)
  let completion : Selector (Except IO.Error α) := {
    tryFn := do
      if ← reply.isResolved then await reply.result? else pure none
    registerFn := fun waiter => BaseIO.chainTask reply.result? fun
      | none => pure ()
      | some result => waiter.race (pure ()) fun promise => promise.resolve (.ok result)
    unregisterFn := pure ()
  }
  let mut options : Array (Selectable (Except IO.Error α)) := #[
    ⟨completion, pure⟩,
    ⟨timer.selector, fun _ => pure (.error (Error.timeout operation).toIOError)⟩]
  if let some ctx := cancel then
    options := options.push ⟨ctx.doneSelector, fun _ =>
      pure (.error (Error.cancelled operation).toIOError)⟩
  try
    Async.ofExcept (← Selectable.one options)
  finally
    timer.stop

/-- Reject a zero timeout for `operation`. -/
def validateTimeout (ms : UInt32) (operation : Operation) : IO Unit :=
  if ms == 0 then
    throw (Error.invalidArgument s!"{operation.describe} timeout must be positive").toIOError
  else pure ()

/-- Run a close action, ignoring any error it raises. -/
def closeQuietly (action : IO Unit) : IO Unit :=
  try action catch _ => pure ()

end Culvert.Internal
