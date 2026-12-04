"""Freeze all independent packet schedules before running the selected hardware setup."""
import stages_r6


class Start(stages_r6.Start):
    series='r7'
    packet_modes=('forced','l1','busy','irq','held0','held1','first')
    retry_seconds=900


def exercise(h,w,wire,out,trial):Start(h,w,wire,out,trial).run()
