#!/usr/bin/env bash
# Bounded, unscored convergence witness for the disposable Kind Service.
# Uses the caller's independent admin probe; never writes a scored probe file.
# Every attempt remains in the proof directory. Fail on malformed evidence,
# or when two consecutive complete groups do not agree before the deadline.
stable_probe() {
  local dir="$1" phase="$2" expected="$3" attempt tag point stable=0 match
  local -a points
  [[ "$expected" = 200 || "$expected" = 0 ]] || return 1
  for attempt in {1..10}; do
    tag="$phase-preflight-$attempt"
    test ! -e "$dir/$tag-probes.txt" && test ! -L "$dir/$tag-probes.txt" || return 1
    probe "$dir" "$tag"
    mapfile -t points < "$dir/$tag-probes.txt"
    [[ "${#points[@]}" -eq 3 ]] || return 1
    match=1
    for point in "${points[@]}"; do
      [[ "$point" =~ ^(0|[1-9][0-9]{2})$ ]] || return 1
      [[ "$point" = "$expected" ]] || match=0
    done
    if [[ "$match" = 1 ]]; then stable=$((stable+1)); else stable=0; fi
    if [[ "$stable" -eq 2 ]]; then return 0; fi
    sleep 1
  done
  echo "UNKNOWN: Service dataplane did not converge for $phase" >&2
  return 1
}
