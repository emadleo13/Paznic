begin;

create or replace function public.record_share_view(scan_id uuid, is_human boolean)
returns void
language sql
security definer
set search_path = pg_catalog, public
as $$
  update public.public_scans
     set views           = views + 1,
         human_views     = human_views + case when is_human then 1 else 0 end,
         first_viewed_at = coalesce(first_viewed_at, now()),
         last_viewed_at  = now()
   where id = scan_id;
$$;

revoke all on function public.record_share_view(uuid, boolean) from public, anon, authenticated;
grant execute on function public.record_share_view(uuid, boolean) to service_role;

create or replace function public.complete_site_verification(
  p_verification_id uuid,
  p_site_id uuid,
  p_method public.verification_method
)
returns boolean
language plpgsql
security definer
set search_path = pg_catalog, public
as $$
declare
  v_site_id uuid;
begin
  update public.site_verifications
     set status = 'verified',
         method = p_method
   where id = p_verification_id
     and site_id = p_site_id
     and status = 'pending'
     and expires_at > pg_catalog.now()
  returning site_id into v_site_id;

  if v_site_id is null then
    return false;
  end if;

  update public.sites
     set verified = true,
         verified_at = coalesce(verified_at, pg_catalog.now())
   where id = p_site_id;

  if not found then
    raise exception 'site not found for verification';
  end if;

  return true;
end;
$$;

revoke all on function public.complete_site_verification(uuid, uuid, public.verification_method)
  from public, anon, authenticated;
grant execute on function public.complete_site_verification(uuid, uuid, public.verification_method)
  to service_role;

commit;
