#!/usr/bin/env perl
use strict;
use warnings;
use Digest::SHA qw(sha256_hex);
use Time::HiRes qw(clock_gettime CLOCK_MONOTONIC sleep);
use Errno qw(EAGAIN EWOULDBLOCK EINTR);
use Fcntl qw(SEEK_SET);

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
    sleep(0.015);
}
