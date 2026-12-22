#!/usr/bin/env perl
use strict;
use warnings;
use Digest::SHA qw(sha256_hex hmac_sha256_hex);
use Time::HiRes qw(clock_gettime CLOCK_MONOTONIC sleep);
use Errno qw(EAGAIN EWOULDBLOCK EINTR);
use Fcntl qw(SEEK_SET F_GETFL F_SETFL O_NONBLOCK);
use Socket qw(AF_INET SOCK_DGRAM inet_aton pack_sockaddr_in unpack_sockaddr_in);

my ($payload_fd, $python_fd, $node_fd) = @ARGV;
open my $copy, '<&=', $payload_fd or die "Perl flight copy: $!\n";
my @peers;
for my $pair ([0, $python_fd], [2, $node_fd]) {
    open my $sock, '+<&=', $pair->[1] or die "Perl flight link: $!\n";
    push @peers, {id => $pair->[0], fh => $sock, seq => 0, stamp => 0, fault => 'W'};
}
my $pin = 'dffd6021bb2bd5b0af676290809ec3a53191dd81c7f70a4b28688a362182986f';
my ($interval, $deadline) = (120, 600);
my ($seq, $last_send, $previous, $isolate_node) = (0, 0, '', 0);
my %issued;
$SIG{PIPE} = 'IGNORE';
$SIG{USR1} = sub { $isolate_node = !$isolate_node };
sub tick { int(clock_gettime(CLOCK_MONOTONIC) * 1000) }
my $birth = tick();
my $ppid0 = getppid();

# ---------------------------------------------------------------------------
# XM1: the cross-mesh link to the hello-mesh crew (merged system only).
# Optional 4th argument: a control socket from Python. Without it, this is
# exactly greeting-control's original Perl voter. XM1 = HG1's bytes, claims,
# vote rows, monotonic stamps and receipts + HB1's HMAC, generation and
# share commitments, over its own loopback UDP socket.
# ---------------------------------------------------------------------------
my $xm_fd = $ARGV[3];
my ($xctl, $xudp, %xm);
my ($xm_late, $xm_dead, $xm_hold) = (700, 1500, 3000);
my ($xm_last, $xm_votes) = (0, '');
if (defined $xm_fd) {
    open $xctl, '+<&=', $xm_fd or die "Perl XM1 control link: $!\n";
    socket($xudp, AF_INET, SOCK_DGRAM, 0) or die "Perl XM1 socket: $!\n";
    bind($xudp, pack_sockaddr_in(0, inet_aton('127.0.0.1'))) or die "Perl XM1 bind: $!\n";
    fcntl($xudp, F_SETFL, fcntl($xudp, F_GETFL, 0) | O_NONBLOCK);
    my ($xport) = unpack_sockaddr_in(getsockname($xudp));
    syswrite($xctl, "XPORT $xport");
}
sub ct_eq {
    my ($x, $y) = @_;
    return 0 unless length($x) == length($y);
    my $d = 0;
    $d |= ord(substr($x, $_, 1)) ^ ord(substr($y, $_, 1)) for 0 .. length($x) - 1;
    return $d == 0;
}
sub xm_config {
    my ($line) = @_;
    my %kv = map { split /=/, $_, 2 } grep { /=/ } split / /, $line;
    return unless defined $kv{gen} && defined $kv{peers} && ($kv{key} // '') =~ /\A[0-9a-f]{64}\z/;
    my (%peers, %commits, @order);
    for (split /,/, $kv{peers}) {
        my ($n, $p) = split /:/;
        next unless defined $p && $p =~ /\A[0-9]+\z/;
        push @order, $n;
        $peers{$n} = {port => $p, heard => 0, seq => 0, stamp => 0, seen => 0, fault => 'OK', rcpt => 0};
    }
    for (split /,/, $kv{commits} // '') { my ($n, $c) = split /:/; $commits{$n} = $c if defined $c; }
    %xm = (gen => $kv{gen}, key => pack('H*', $kv{key}), peers => \%peers, order => \@order,
           commits => \%commits, seq => 0, issued => {}, alarm => 0);
}
sub xm_alarm { $xm{alarm} = tick() + $xm_hold; return }
sub xm_frame {
    my ($pkt, $fport, $faddr) = @_;
    my $time = tick();
    return xm_alarm() if $faddr ne inet_aton('127.0.0.1');
    my $bar = rindex($pkt, '|');
    return xm_alarm() if $bar < 0 || substr($pkt, 0, 4) ne 'XM1|';
    my ($body, $mac) = (substr($pkt, 0, $bar), substr($pkt, $bar + 1));
    return xm_alarm() unless ct_eq(hmac_sha256_hex($body, $xm{key}), $mac);   # forged
    my @f = split /\|/, $body, -1;
    return xm_alarm() unless @f == 11;
    return unless $f[1] eq $xm{gen};                                       # ghost of an older generation
    my $p = $xm{peers}{$f[2]};
    return xm_alarm() unless $p && $fport == $p->{port};
    # From here on, HG1 semantics: a fault is attributed to the sender.
    my ($seq, $stamp) = @f[3, 4];
    if ($seq !~ /\A[0-9]{1,15}\z/ || $stamp !~ /\A[0-9]{1,15}\z/
        || ($p->{heard} && $seq <= $p->{seq}) || $stamp < $p->{stamp} || $stamp > $time) {
        $p->{fault} = 'SEQ';
        return;
    }
    @{$p}{qw(heard seq stamp seen)} = (1, $seq, $stamp, $time);
    my ($token, $claim, $share, $native, undef, $rcpt) = @f[5 .. 10];
    my $raw;
    if ($token eq '-') { $raw = $f[2] eq 'py' ? undef : '' }   # the hello-mesh UI holds no copy
    elsif ($token =~ /\A(?:[0-9a-f]{2}){1,64}\z/) { $raw = pack('H*', $token) }
    else { $p->{fault} = $token eq '!' ? 'BYTES' : 'FRAME'; return }
    if (defined $raw) {
        my $actual = sha256_hex($raw);
        if ($actual ne $claim) { $p->{fault} = 'CLAIM'; return }
        if ($raw ne 'Hello, World!' || $actual ne $pin) { $p->{fault} = 'BYTES'; return }
    } elsif ($claim ne '-') { $p->{fault} = 'FRAME'; return }
    if ($share ne '-') {
        my $c = $xm{commits}{$f[2]};
        unless ($share =~ /\A[0-9a-f]{26}\z/ && defined $c && sha256_hex(pack('H*', $share)) eq $c) {
            $p->{fault} = 'SHARE';   # the bytes it released contradict its commitment
            return;
        }
    }
    $p->{native} = $native;
    $p->{rcpt} = 0;
    for (split /,/, $rcpt) { my ($n, $s) = split /:/; $p->{rcpt} = $s if defined $s && $n eq 'pl' }
    $p->{fault} = 'OK';
}
sub xm_status {
    my ($p, $time) = @_;
    return 'ALARM' if $time < $xm{alarm};
    return 'WAIT' unless $p->{heard};
    my $age = $time - $p->{seen};
    return 'DEAD' if $age > $xm_dead;
    return 'LATE' if $age > $xm_late;
    return $p->{fault} if $p->{fault} ne 'OK';
    my $t = $xm{issued}{$p->{rcpt}};
    return defined $t && $time - $t <= $xm_late ? 'OK' : 'RCPT';
}
sub xm_send {
    my ($time, $token, $claim, $votes) = @_;
    my @names = @{$xm{order}};
    my $cross = join ';', map { "$_=" . xm_status($xm{peers}{$_}, $time) } @names;
    my $rcpt = join ',', map { "$_:" . $xm{peers}{$_}{seq} } @names;
    my $n = ++$xm{seq};
    $xm{issued}{$n} = $time;
    delete @{$xm{issued}}{grep { $time - $xm{issued}{$_} > 5000 } keys %{$xm{issued}}};
    my $body = join '|', 'XM1', $xm{gen}, 'pl', $n, $time, $token, $claim, '-', $votes, $cross, $rcpt;
    my $frame = $body . '|' . hmac_sha256_hex($body, $xm{key});
    send($xudp, $frame, 0, pack_sockaddr_in($xm{peers}{$_}{port}, inet_aton('127.0.0.1'))) for @names;
}
sub xm_tick {
    my ($time, $token, $claim, $votes) = @_;
    my $len = sysread($xctl, my $rec, 4096);
    if (defined $len) {
        exit 0 unless $len;                          # Python closed the control link: Python is gone
        xm_config($1) if $rec =~ /\AXCFG (.*)\z/s;
    }
    return unless %xm;
    for (1 .. 64) {
        my $from = recv($xudp, my $pkt, 2048, 0);
        last unless defined $from;
        my ($fport, $faddr) = unpack_sockaddr_in($from);
        xm_frame($pkt, $fport, $faddr);
    }
    if ($time - $xm_last >= $interval || $votes ne $xm_votes) {
        xm_send($time, $token, $claim, $votes);
        ($xm_last, $xm_votes) = ($time, $votes);
    }
}

sub sample {
    return undef unless defined sysseek($copy, 0, SEEK_SET);
    my $len = sysread($copy, my $raw, 65);
    return defined($len) && $len <= 64 ? $raw : undef;
}
sub inspect_copy {
    my ($raw, $claim) = @_;
    return 'R' unless defined $raw;
    my $actual = sha256_hex($raw);
    return 'H' if $actual ne $claim;
    return 'B' if $raw ne 'Hello, World!';
    return $actual eq $pin ? 'G' : 'H';
}
sub receive_frame {
    my ($p) = @_;
    return if $p->{fault} eq 'X';
    my $len = sysread($p->{fh}, my $frame, 1024);
    if (!defined $len) {
        $p->{fault} = 'X' unless $! == EAGAIN || $! == EWOULDBLOCK || $! == EINTR;
        return;
    }
    if (!$len) { $p->{fault} = 'X'; return }
    unless ($frame =~ /\AHG1 ([012]) ([1-9][0-9]{0,14}) ([0-9]{1,15}) (!|-|(?:[0-9a-f]{2}){1,64}) ([0-9a-f]{64}) ([GWLXFSBHRA]{3}) ([0-9]{1,15}) ([0-9]{1,15}) ([0-9]{1,15})\z/ && $1 == $p->{id}) {
        $p->{fault} = 'F';
        return;
    }
    my ($next, $stamp, $token, $claim, $echo) = ($2, $3, $4, $5, $8);
    if ($next <= $p->{seq} || $stamp < $p->{stamp} || $stamp > tick()) {
        $p->{fault} = 'S';
        return;
    }
    $p->{raw} = $token eq '!' ? undef : pack('H*', $token eq '-' ? '' : $token);
    @{$p}{qw(seq stamp claim echo fault)} = ($next, $stamp, $claim, $echo, '');
}
sub verdict {
    my ($p, $time) = @_;
    return 'L' if $p->{fault} eq 'W' && $time - $birth >= $deadline;
    return $p->{fault} if $p->{fault};
    return 'L' if $time - $p->{stamp} >= $deadline;
    my $integrity = inspect_copy($p->{raw}, $p->{claim});
    return $integrity if $integrity ne 'G';
    my $echo = $issued{$p->{echo}};
    return defined $echo && $time - $echo < $deadline ? 'G' : 'A';
}
while (1) {
    receive_frame($_) for @peers;
    my $time = tick();
    my $raw = sample();
    my $claim = sha256_hex($raw // '');
    my $votes = join '', verdict($peers[0], $time), inspect_copy($raw, $claim), verdict($peers[1], $time);
    my $token = !defined $raw ? '!' : length($raw) ? unpack('H*', $raw) : '-';
    my $signature = "$votes $token";
    if ($signature ne $previous || $time - $last_send >= $interval) {
        $previous = $signature;
        $last_send = $time;
        $issued{++$seq} = $time;
        delete @issued{grep { $time - $issued{$_} >= $deadline } keys %issued};
        my $frame = join ' ', 'HG1', 1, $seq, $time, $token, $claim, $votes, $peers[0]{seq}, 0, $peers[1]{seq};
        for my $p (@peers) {
            next if $p->{fault} eq 'X' || ($isolate_node && $p->{id} == 2);
            my $n = syswrite($p->{fh}, $frame);
            $p->{fault} = 'X' if !defined($n) && $! != EAGAIN && $! != EWOULDBLOCK && $! != EINTR;
        }
    }
    xm_tick($time, $token, $claim, $votes) if $xctl;
    # Round-1 fix: a second and third way to notice the director is gone (PDEATHSIG was
    # the only one). Python's own socket closing, or being re-parented, means it died.
    exit 0 if $peers[0]{fault} eq 'X' || getppid() != $ppid0;
    sleep(0.015);
}
